"""Recognize the static libc++ allocation path and forwarding delete thunks in ELF."""

import ida_funcs
import ida_segment
import ida_ua as ua

from .cpp_coroutine_instructions import (
    RAX,
    RBP,
    RDI,
    RSI,
    RSP,
    _imm,
    _insn,
    _next,
    _reg,
    _runtime,
    _sequence,
    frame_body,
)
from .cpp_rtti import ItaniumRtti, InvalidLayout

RBX = 3


def _entry(pc):
    func = ida_funcs.get_func(pc)
    return func and func.start_ea == pc


def allocation(op):
    if op.type != ua.o_near or not _entry(op.addr):
        return False
    seg = ida_segment.getseg(op.addr)
    if not seg or ida_segment.get_segm_name(seg).lstrip("._") != "lcxx_override":
        return False
    prefix = _sequence(frame_body(op.addr), "push", "push", "mov", "cmp", "adc")
    if not prefix:
        return False
    save, pad, copy, check, adjust = prefix
    if not (
        _reg(save.ops[0], RBX)
        and _reg(pad.ops[0], RAX)
        and _reg(copy.ops[0], RBX)
        and _reg(copy.ops[1], RDI)
        and _reg(check.ops[0], RDI)
        and _imm(check.ops[1], 1)
        and _reg(adjust.ops[0], RBX)
        and _imm(adjust.ops[1], 0)
    ):
        return False
    pc = _next(adjust)
    for _ in range(4):
        insn = _insn(pc)
        if not insn or insn.get_canon_mnem() != "nop":
            break
        pc = _next(insn)
    retry = _sequence(
        pc, "mov", "call", "test", "jnz", "call", "test", "jz", "call", "jmp"
    )
    if not retry:
        return False
    arg, malloc, result, success, handler, present, failure, invoke, loop = retry
    if not (
        _reg(arg.ops[0], RDI)
        and _reg(arg.ops[1], RBX)
        and _runtime(malloc.ops[0], "malloc")
        and all(_reg(t.ops[k], RAX) for t in (result, present) for k in (0, 1))
        and handler.ops[0].type == ua.o_near
        and _reg(invoke.ops[0], RAX)
        and loop.ops[0].type == success.ops[0].type == failure.ops[0].type == ua.o_near
        and loop.ops[0].addr == pc
        and success.ops[0].addr == _next(loop)
    ):
        return False
    epilogue = _sequence(success.ops[0].addr, "add", "pop", "pop")
    if not epilogue:
        return False
    release, saved, base = epilogue
    ret = _insn(_next(base))
    if not (
        _reg(release.ops[0], RSP)
        and _imm(release.ops[1], 8)
        and _reg(saved.ops[0], RBX)
        and _reg(base.ops[0], RBP)
        and ret
        and ret.get_canon_mnem() in ("ret", "retn")
        and _next(ret) == failure.ops[0].addr
    ):
        return False
    # The failure path supplies std::bad_alloc's own type_info as the throw argument.
    pc = failure.ops[0].addr
    for _ in range(12):
        insn = _insn(pc)
        if not insn:
            return False
        m = insn.get_canon_mnem()
        dst, src = insn.ops[0], insn.ops[1]
        if m not in ("mov", "call", "lea", "push", "pop"):
            return False
        if _reg(dst, RSI) and m == "lea" and src.type == ua.o_mem:
            tail = _sequence(_next(insn), "lea", "mov", "call")
            if not tail:
                return False
            cleanup, obj, throw = tail
            if not (
                _reg(cleanup.ops[0], 2)
                and cleanup.ops[1].type == ua.o_mem
                and _entry(cleanup.ops[1].addr)
                and _reg(obj.ops[0], RDI)
                and _reg(obj.ops[1], RBX)
                and throw.ops[0].type == ua.o_near
                and _entry(throw.ops[0].addr)
            ):
                return False
            try:
                return ItaniumRtti(8).type_header(src.addr)[1] == "St9bad_alloc"
            except InvalidLayout:
                return False
        pc = _next(insn)
    return False


def forwards_to_free(op):
    for _ in range(3):
        if _runtime(op, "free"):
            return True
        if op.type != ua.o_near or not _entry(op.addr):
            return False
        pc = frame_body(op.addr)
        if pc != op.addr:
            pop = _insn(pc)
            if not pop or pop.get_canon_mnem() != "pop" or not _reg(pop.ops[0], RBP):
                return False
            pc = _next(pop)
        jump = _insn(pc)
        if not jump or jump.get_canon_mnem() != "jmp":
            return False
        op = jump.ops[0]
    return False
