"""Bounded x86-64 instruction walks shared by the System V coroutine readers."""

import ida_bytes
import ida_funcs
import ida_idp
import ida_name
import ida_segment
import ida_ua as ua
import idautils

RAX, RSP, RBP, RSI, RDI = 0, 4, 5, 6, 7


def _insn(ea):
    seg = ida_segment.getseg(ea)
    if (
        seg
        and seg.perm & ida_segment.SEGPERM_EXEC
        and ida_bytes.is_code(ida_bytes.get_flags(ea))
    ):
        return idautils.DecodeInstruction(ea)
    return None


def _field(op, base):
    if op.type in (ua.o_phrase, ua.o_displ) and not op.specflag1 and op.reg == base:
        return op.addr
    return None


def _runtime(op, symbol):
    return op.type == ua.o_near and ida_name.get_ea_name(op.addr).lstrip(".") == symbol


def _reg(op, reg, dtype=ua.dt_qword):
    return op.type == ua.o_reg and op.reg == reg and op.dtype == dtype


def _imm(op, value):
    return op.type == ua.o_imm and op.value == value


def _sequence(pc, *mnemonics):
    instructions = []
    for mnemonic in mnemonics:
        insn = _insn(pc)
        if not insn or insn.get_canon_mnem() != mnemonic:
            return None
        instructions.append(insn)
        pc += insn.size
    return instructions


def _next(insn):
    return insn.ea + insn.size


def frame_body(pc):
    prologue = _sequence(pc, "push", "mov")
    if prologue:
        save, setup = prologue
        if (
            _reg(save.ops[0], RBP)
            and _reg(setup.ops[0], RBP)
            and _reg(setup.ops[1], RSP)
        ):
            return _next(setup)
    return pc


def _reachable(entry, pending, *, preserve_rax=False):
    """Walk known code paths while RDI still holds the incoming frame."""
    owner = ida_funcs.get_func(entry)
    protected = {RDI, ida_idp.str2reg("dil")}
    if preserve_rax:
        protected.update((RAX, ida_idp.str2reg("al"), ida_idp.str2reg("ah")))
    seen = set()
    while pending and len(seen) < 128:
        pc = pending.pop()
        if pc in seen or not entry <= pc < entry + 1024:
            continue
        seen.add(pc)
        target_owner = ida_funcs.get_func(pc)
        if target_owner and (not owner or owner.start_ea != target_owner.start_ea):
            continue
        insn = _insn(pc)
        if not insn:
            continue
        m = insn.get_canon_mnem()
        dst = insn.ops[0]
        yield insn
        if m.startswith("j"):
            if dst.type == ua.o_near:
                pending.append(dst.addr)
            if m == "jmp":
                continue
        elif m == "push" and dst.type == ua.o_reg and dst.reg == 5:
            pass
        elif m not in (
            "mov",
            "movzx",
            "movsx",
            "cmp",
            "test",
            "inc",
            "add",
            "sub",
            "nop",
            "lea",
            "xor",
            "and",
            "or",
        ):
            continue
        elif dst.type == ua.o_reg and m not in ("cmp", "test") and dst.reg in protected:
            # Stop after a write to the frame argument or an address kept in RAX.
            continue
        pending.append(pc + insn.size)
