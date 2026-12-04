"""Identify static libc++abi primary throws from the exception header and unwind handoff."""

from itertools import islice

import idautils
import ida_funcs
import ida_ua as ua

from .cpp_coroutine_instructions import (
    RAX,
    RDI,
    RSI,
    RSP,
    _field,
    _imm,
    _insn,
    _next,
    _reg,
    _sequence,
    frame_body,
)

from .cpp_rtti import read_cstring

SYSV_ARGS = (RDI, RSI, 2)
WINDOWS_ARGS = (1, 2, 8)  # RCX, RDX, R8
SYSV_SAVED = (3, 5, 12, 13, 14, 15)
WINDOWS_SAVED = (*SYSV_SAVED, RSI, RDI)
CLANG_EXCEPTION_CLASS = 0x434C4E47432B2B00


def pe_unwind_evidence(call):
    """Check that the Windows libc++abi handoff reaches the libunwind raiser."""
    dest = call.ops[0].addr
    func = ida_funcs.get_func(dest)
    if not func or func.start_ea != dest:
        return None
    for pc in islice(idautils.FuncItems(dest), 32):
        insn = _insn(pc)
        if not insn:
            continue
        op, src = insn.ops[0], insn.ops[1]
        if insn.get_canon_mnem() == "push" and op.type == ua.o_imm:
            address = op.value
        elif insn.get_canon_mnem() == "lea" and _reg(op, 2) and src.type == ua.o_mem:
            address = src.addr
        else:
            continue
        if read_cstring(address) == "libunwind: _Unwind_RaiseException(ex_obj=%p)\n":
            return dict(unwind_target=hex(dest), unwind_diagnostic=hex(address))


def _saved_arguments(ea, arg_regs, nonvolatile):
    func = ida_funcs.get_func(ea)
    if not func or func.start_ea != ea:
        return None
    pc = frame_body(ea)
    for _ in range(6):
        insn = _insn(pc)
        if not insn or insn.get_canon_mnem() != "push" or insn.ops[0].type != ua.o_reg:
            break
        pc = _next(insn)
    stack_size = 0
    if arg_regs == WINDOWS_ARGS:
        sub = _insn(pc)
        if not (
            sub
            and sub.get_canon_mnem() == "sub"
            and _reg(sub.ops[0], RSP)
            and sub.ops[1].type == ua.o_imm
            and 32 <= sub.ops[1].value <= 128
        ):
            return None
        stack_size = sub.ops[1].value
        pc = _next(sub)
    copies = _sequence(pc, "mov", "mov", "mov")
    if not copies:
        return None
    saved = []
    for insn, reg in zip(copies, reversed(arg_regs)):
        dst = insn.ops[0]
        if not (
            _reg(insn.ops[1], reg) and dst.reg in nonvolatile and _reg(dst, dst.reg)
        ):
            return None
        saved.append(dst.reg)
    if len(set(saved)) == 3:
        return _next(copies[-1]), stack_size, *saved


def _offset(op, reg):
    n = _field(op, reg)
    return n - (1 << 64) if n is not None and n >= (1 << 63) else n


def _primary(ea, arg_regs, nonvolatile):
    args = _saved_arguments(ea, arg_regs, nonvolatile)
    if not args:
        return None
    pc, stack_size, cleanup, typeinfo, obj = args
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
        "lea",
        "mov",
        "mov",
    )
    if not seq:
        return None
    (
        header,
        zero,
        unexpected,
        put_unexpected,
        terminate,
        put_terminate,
        put_type,
        put_cleanup,
        tag,
        put_tag,
        destructor,
        put_fn,
        result,
    ) = seq
    base = _offset(header.ops[1], arg_regs[0])
    unwind = _offset(put_tag.ops[0], obj)
    if base is None or unwind is None or not -512 <= base < unwind < 0:
        return None
    header_reg = header.ops[0].reg
    if not (
        _reg(header.ops[0], header_reg)
        and header_reg in nonvolatile
        and header_reg not in (obj, cleanup, typeinfo)
        and _imm(zero.ops[1], 0)
        and zero.ops[0].dtype == ua.dt_qword
        and _offset(zero.ops[0], arg_regs[0]) == base + 8
        and unexpected.ops[0].type == terminate.ops[0].type == ua.o_near
        and unexpected.ops[0].addr != terminate.ops[0].addr
        and _reg(tag.ops[0], RAX)
        and _imm(tag.ops[1], CLANG_EXCEPTION_CLASS)
        and _reg(destructor.ops[0], RAX)
        and destructor.ops[1].type == ua.o_mem
        and _insn(destructor.ops[1].addr)
        and _reg(result.ops[0], RAX)
        and _reg(result.ops[1], header_reg)
    ):
        return None
    for insn, reg, offset in (
        (put_type, typeinfo, base + 16),
        (put_cleanup, cleanup, base + 24),
        (put_unexpected, RAX, base + 32),
        (put_terminate, RAX, base + 40),
        (put_tag, RAX, unwind),
        (put_fn, RAX, unwind + 8),
    ):
        if not (
            _reg(insn.ops[1], reg)
            and insn.ops[0].dtype == ua.dt_qword
            and _offset(insn.ops[0], obj) == offset
        ):
            return None
    pc = _next(result)
    if stack_size:
        add = _insn(pc)
        if not (
            add
            and add.get_canon_mnem() == "add"
            and _reg(add.ops[0], RSP)
            and _imm(add.ops[1], stack_size)
        ):
            return None
        pc = _next(add)
    for _ in range(7):
        insn = _insn(pc)
        if not insn:
            return None
        if insn.get_canon_mnem() in ("ret", "retn"):
            return unwind - base, tag.ea
        if (
            insn.get_canon_mnem() != "pop"
            or insn.ops[0].type != ua.o_reg
            or insn.ops[0].reg == RAX
        ):
            return None
        pc = _next(insn)


def throw(ea, *, windows=False):
    arg_regs, nonvolatile = (
        (WINDOWS_ARGS, WINDOWS_SAVED) if windows else (SYSV_ARGS, SYSV_SAVED)
    )
    args = _saved_arguments(ea, arg_regs, nonvolatile)
    if not args:
        return None
    pc, _, cleanup, typeinfo, obj = args
    seq = _sequence(
        pc,
        "call",
        "inc",
        "mov",
        "mov",
        "mov",
        "call",
        "mov",
        "mov",
        "lea",
        "call",
        "mov",
        "call",
    )
    if not seq:
        return None
    (
        globals_,
        inc,
        arg1,
        arg2,
        arg3,
        init,
        save,
        refcount,
        unwind,
        raise_,
        failed_arg,
        fail,
    ) = seq
    if not (
        all(i.ops[0].type == ua.o_near for i in (globals_, init, raise_, fail))
        and len({i.ops[0].addr for i in (globals_, init, raise_, fail)}) == 4
        and _field(inc.ops[0], RAX) == 8
        and inc.ops[0].dtype == ua.dt_dword
        and all(
            _reg(i.ops[0], dst) and _reg(i.ops[1], src)
            for i, dst, src in (
                (arg1, arg_regs[0], obj),
                (arg2, arg_regs[1], typeinfo),
                (arg3, arg_regs[2], cleanup),
            )
        )
        and save.ops[0].reg in nonvolatile
        and _reg(save.ops[0], save.ops[0].reg)
        and _reg(save.ops[1], RAX)
        and _field(refcount.ops[0], RAX) == 8
        and refcount.ops[0].dtype == ua.dt_qword
        and _imm(refcount.ops[1], 1)
        and _reg(unwind.ops[0], arg_regs[0])
        and _reg(failed_arg.ops[0], arg_regs[0])
        and _reg(failed_arg.ops[1], save.ops[0].reg)
    ):
        return None
    primary = _primary(init.ops[0].addr, arg_regs, nonvolatile)
    if primary and _field(unwind.ops[1], RAX) == primary[0]:
        details = pe_unwind_evidence(raise_) if windows else {}
        if details is None:
            return None
        return dict(
            **details,
            kind="throw",
            runtime_api="__cxa_throw",
            runtime_evidence="libcpp_primary_exception",
            primary_initializer=hex(init.ops[0].addr),
            exception_class_load=hex(primary[1]),
            unwind_call=hex(raise_.ea),
        )
