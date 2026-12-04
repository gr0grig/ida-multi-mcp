"""Identify the cdecl primary throw path in the LLVM-MinGW i686 runtime."""

import ida_funcs
import ida_ua as ua

from .cpp_coroutine_instructions import _field, _imm, _insn, _next, _reg, _sequence
from .cpp_libcpp_eh import CLANG_EXCEPTION_CLASS, pe_unwind_evidence

EAX, ECX, ESP = 0, 1, 4


def reg(op, value):
    return _reg(op, value, ua.dt_dword)


def field(op, base):
    offset = _field(op, base)
    if offset is not None and op.dtype == ua.dt_dword:
        return (offset & 0x7FFFFFFF) - (offset & 0x80000000)


def arguments(ea, count):
    """Match saved registers and loads of all three incoming cdecl arguments."""
    func = ida_funcs.get_func(ea)
    if not func or func.start_ea != ea:
        return None
    pushes = _sequence(ea, *["push"] * count)
    if not pushes:
        return None
    saved = [p.ops[0].reg for p in pushes]
    if len(set(saved)) != count or any(
        not reg(p.ops[0], r) or r not in (3, 5, 6, 7) for p, r in zip(pushes, saved)
    ):
        return None
    loads = _sequence(_next(pushes[-1]), "mov", "mov", "mov")
    if not loads:
        return None
    args = {}
    for insn in loads:
        dst, src = insn.ops[0], insn.ops[1]
        if not (
            dst.reg in saved
            and reg(dst, dst.reg)
            and src.type == ua.o_displ
            and src.dtype == ua.dt_dword
            and src.specflag1
            and src.specflag2 == 0x24
        ):
            return None
        args[src.addr - 4 * count] = dst.reg
    if set(args) == {4, 8, 12} and len(set(args.values())) == 3:
        return _next(loads[-1]), saved, args[4], args[8], args[12]


def primary(ea):
    entry = arguments(ea, 4)
    if not entry:
        return None
    pc, saved, obj, typeinfo, dtor = entry
    seq = _sequence(
        pc,
        "lea",
        "mov",
        "call",
        "mov",
        "call",
        "mov",
        "mov",
        "mov",
        "mov",
        "mov",
        "mov",
        "mov",
    )
    if not seq:
        return None
    header, zero, get1, put1, get2, put2, ty, cleanup, high, low, callback, result = seq
    base = field(header.ops[1], obj)
    unwind = field(low.ops[0], obj)
    ref = field(zero.ops[0], obj)
    h = header.ops[0].reg
    if (
        None in (base, unwind, ref)
        or not -256 <= base < ref < unwind < 0
        or h not in saved
        or h in (obj, typeinfo, dtor)
        or not reg(header.ops[0], h)
        or not _imm(zero.ops[1], 0)
        or not reg(result.ops[0], EAX)
        or not reg(result.ops[1], h)
    ):
        return None
    if (
        get1.ops[0].type != ua.o_near
        or get2.ops[0].type != ua.o_near
        or get1.ops[0].addr == get2.ops[0].addr
    ):
        return None
    for insn, offset, src in (
        (ty, base, typeinfo),
        (cleanup, base + 4, dtor),
        (put1, base + 8, EAX),
        (put2, base + 12, EAX),
    ):
        if field(insn.ops[0], obj) != offset or not reg(insn.ops[1], src):
            return None
    if not (
        field(high.ops[0], obj) == unwind + 4
        and _imm(high.ops[1], CLANG_EXCEPTION_CLASS >> 32)
        and _imm(low.ops[1], CLANG_EXCEPTION_CLASS & 0xFFFFFFFF)
        and field(callback.ops[0], obj) == unwind + 8
        and callback.ops[1].type == ua.o_imm
        and _insn(callback.ops[1].value)
    ):
        return None
    pc = _next(result)
    for r in reversed(saved):
        pop = _insn(pc)
        if not pop or pop.get_canon_mnem() != "pop" or not reg(pop.ops[0], r):
            return None
        pc = _next(pop)
    ret = _insn(pc)
    if ret and ret.get_canon_mnem() in ("ret", "retn") and ret.ops[0].type == ua.o_void:
        return ref - base, unwind - base, high.ea


def throw(ea):
    entry = arguments(ea, 3)
    if not entry:
        return None
    pc, saved, obj, typeinfo, dtor = entry
    seq = _sequence(
        pc,
        "call",
        "inc",
        "push",
        "push",
        "push",
        "call",
        "add",
        "mov",
        "mov",
        "add",
        "push",
        "call",
        "add",
        "mov",
        "call",
    )
    if not seq:
        return None
    (
        globals_,
        inc,
        arg3,
        arg2,
        arg1,
        init,
        pop3,
        save,
        refcount,
        advance,
        arg,
        raise_,
        pop1,
        on_fail,
        fail,
    ) = seq
    calls = (globals_, init, raise_, fail)
    h = save.ops[0].reg
    if not (
        all(i.ops[0].type == ua.o_near for i in calls)
        and len({i.ops[0].addr for i in calls}) == 4
        and field(inc.ops[0], EAX) == 4
        and all(
            reg(i.ops[0], r) for i, r in ((arg3, dtor), (arg2, typeinfo), (arg1, obj))
        )
        and reg(pop3.ops[0], ESP)
        and _imm(pop3.ops[1], 12)
        and h in saved
        and reg(save.ops[0], h)
        and reg(save.ops[1], EAX)
        and _imm(refcount.ops[1], 1)
        and reg(advance.ops[0], EAX)
        and reg(arg.ops[0], EAX)
        and reg(pop1.ops[0], ESP)
        and _imm(pop1.ops[1], 4)
        and reg(on_fail.ops[0], ECX)
        and reg(on_fail.ops[1], h)
    ):
        return None
    layout = primary(init.ops[0].addr)
    if (
        layout
        and field(refcount.ops[0], EAX) == layout[0]
        and _imm(advance.ops[1], layout[1])
    ):
        details = pe_unwind_evidence(raise_)
        if details is None:
            return None
        return dict(
            **details,
            kind="throw",
            runtime_api="__cxa_throw",
            runtime_evidence="libcpp_primary_exception",
            primary_initializer=hex(init.ops[0].addr),
            exception_class_load=hex(layout[2]),
            unwind_call=hex(raise_.ea),
        )
