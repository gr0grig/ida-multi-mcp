"""Bounded instruction evidence for optimized System V x86-64 coroutine frames."""

from itertools import islice

import ida_bytes
import ida_funcs
import ida_idp
import ida_name
import ida_segment
import ida_ua as ua
import idautils

from .cpp_rtti import read_pointer

# Processor-module numbers for the SysV argument and return registers.
RAX, RSP, RSI, RDI = 0, 4, 6, 7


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


def _factory(ea):
    """Trace the two header words from operator new to a straight-line return."""
    regs = {}
    slots = [None, None]
    size = None
    pc = ea
    for _ in range(48):
        insn = _insn(pc)
        if not insn:
            return None
        pc += insn.size
        m = insn.get_canon_mnem()
        dst, src = insn.ops[0], insn.ops[1]
        if m == "call":
            if size is not None or not _runtime(dst, "_Znwm"):
                return None
            size = regs.get(RDI)
            if not isinstance(size, int) or size < 16:
                return None
            regs.clear()
        elif m in ("ret", "retn"):
            if (
                size
                and all(isinstance(s, int) and s and _insn(s) for s in slots)
                and len({ea, *slots}) == 3
            ):
                return slots[0], slots[1], size
            return None
        elif (
            m in ("add", "sub")
            and dst.type == ua.o_reg
            and dst.reg == RSP
            and src.type == ua.o_imm
        ):
            continue
        elif m in ("push", "pop", "endbr64"):
            if m != "endbr64" and dst.type != ua.o_reg:
                return None
            if m == "pop":
                if size and dst.reg == RAX:
                    return None
                regs.pop(dst.reg, None)
        elif m in ("mov", "lea", "movq", "movhps", "punpcklqdq", "movups", "movaps"):
            if src.type == ua.o_imm:
                value = src.value
            elif src.type == ua.o_reg:
                value = regs.get(src.reg)
            elif src.type == ua.o_mem:
                value = (
                    src.addr
                    if m == "lea"
                    else (
                        read_pointer(src.addr, 8) if src.dtype == ua.dt_qword else None
                    )
                )
            else:
                value = None
            if dst.type == ua.o_reg:
                if size and dst.reg == RAX:
                    return None
                if m in ("movhps", "punpcklqdq"):
                    value = (regs.get(dst.reg), value)
                if ua.get_dtype_size(dst.dtype) not in (4, 8, 16):
                    return None
                if isinstance(value, int) and dst.dtype == ua.dt_dword:
                    value &= 0xFFFFFFFF
                regs[dst.reg] = value
            elif size:
                offset = _field(dst, RAX)
                width = ua.get_dtype_size(dst.dtype)
                if offset is None or offset + width > size:
                    return None
                if offset == 0 and width == 16 and isinstance(value, tuple):
                    slots[:] = value
                elif offset in (0, 8) and width == 8:
                    slots[offset // 8] = value
                elif offset < 16:
                    return None
        else:
            return None
    return None


def _destroy(resume, destroy, size):
    insn = _insn(destroy)
    if not insn:
        return None
    dst, src = insn.ops[0], insn.ops[1]
    jump = _insn(destroy + insn.size)
    if not jump or jump.get_canon_mnem() != "jmp":
        return None
    target = jump.ops[0]
    if (
        insn.get_canon_mnem() == "mov"
        and dst.type == ua.o_reg
        and dst.reg == RSI
        and dst.dtype == ua.dt_dword
        and src.type == ua.o_imm
        and src.value == size
        and _runtime(target, "_ZdlPvm")
    ):
        return "sized_delete", None
    state = _field(dst, RDI)
    if (
        insn.get_canon_mnem() == "or"
        and state is not None
        and 16 <= state <= size - 2
        and dst.dtype == ua.dt_word
        and src.type == ua.o_imm
        and src.value == 1
        and target.type == ua.o_near
        and target.addr == resume
    ):
        return "state_bit_and_actor", state
    return None


def _completion(resume, state, size):
    """Follow direct branches from a state read to an explicit null resume store."""
    first = _insn(resume)
    if not first:
        return None
    dst, src = first.ops[0], first.ops[1]
    pc = resume + first.size
    if state is None:
        if first.get_canon_mnem() != "cmp" or src.type != ua.o_imm:
            return None
        state = _field(dst, RDI)
        if state is None or not 16 <= state <= size - ua.get_dtype_size(dst.dtype):
            return None
        # Clang sometimes loads a local between the state comparison and branch.
        move = _insn(pc)
        if (
            move
            and move.get_canon_mnem() == "mov"
            and move.ops[0].type == ua.o_reg
            and move.ops[0].reg != RDI
            and move.ops[0].dtype == ua.dt_dword
        ):
            pc += move.size
    elif (
        first.get_canon_mnem() != "movzx"
        or dst.type != ua.o_reg
        or dst.reg != RAX
        or src.dtype != ua.dt_word
        or _field(src, RDI) != state
    ):
        return None
    else:
        test = _insn(pc)
        if not (
            test
            and test.get_canon_mnem() == "test"
            and test.ops[0].type == ua.o_reg
            and test.ops[0].reg == ida_idp.str2reg("al")
            and test.ops[1].type == ua.o_imm
            and test.ops[1].value == 1
        ):
            return None
        pc += test.size
    branch = _insn(pc)
    if (
        not branch
        or branch.get_canon_mnem() not in ("jz", "jnz")
        or branch.ops[0].type != ua.o_near
    ):
        return None
    pending = [branch.ops[0].addr, pc + branch.size]
    owner = ida_funcs.get_func(resume)
    seen = set()
    while pending and len(seen) < 128:
        pc = pending.pop()
        if pc in seen or not resume <= pc < resume + 1024:
            continue
        seen.add(pc)
        target_owner = ida_funcs.get_func(pc)
        if target_owner and (not owner or owner.start_ea != target_owner.start_ea):
            continue
        insn = _insn(pc)
        if not insn:
            continue
        m = insn.get_canon_mnem()
        dst, src = insn.ops[0], insn.ops[1]
        if (
            m == "mov"
            and _field(dst, RDI) == 0
            and dst.dtype == ua.dt_qword
            and src.type == ua.o_imm
            and src.value == 0
        ):
            return pc
        if m.startswith("j"):
            if dst.type == ua.o_near:
                pending.append(dst.addr)
            if m == "jmp":
                continue
        elif m not in (
            "mov",
            "movzx",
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
        elif (
            dst.type == ua.o_reg
            and m not in ("cmp", "test")
            and dst.reg in (RDI, ida_idp.str2reg("dil"))
        ):
            # A write to any alias of RDI loses the original frame argument.
            continue
        pending.append(pc + insn.size)
    return None


def _group(ea):
    parts = _factory(ea)
    if not parts:
        return None
    resume, destroy, size = parts
    disposal = _destroy(resume, destroy, size)
    if not disposal:
        return None
    completion = _completion(resume, disposal[1], size)
    if completion is not None:
        return dict(
            ramp=hex(ea),
            resume=hex(resume),
            destroy=hex(destroy),
            allocation_size=size,
            completion_store=hex(completion),
            destroy_evidence=disposal[0],
            evidence="coroutine_instructions",
        )


def _sources(entry):
    """Find factories referencing a helper directly or through a pointer pool."""
    starts = set()
    direct = list(islice(idautils.DataRefsTo(entry), 33))
    if len(direct) > 32:
        return set()
    for ref in direct:
        if _insn(ref):
            refs = [ref]
        elif read_pointer(ref, 8) == entry:
            refs = list(islice(idautils.DataRefsTo(ref), 33))
            if len(refs) > 32:
                return set()
        else:
            continue
        for item in refs:
            func = ida_funcs.get_func(item)
            if func:
                starts.add(func.start_ea)
                if len(starts) > 32:
                    return set()
    return starts


def candidate(ea, role=None, resume=None):
    if not _insn(ea):
        return None
    func = ida_funcs.get_func(ea)
    if role is None and func and func.start_ea == ea:
        group = _group(ea)
        if group:
            return dict(kind="coroutine_ramp_candidate", **group)
    groups = []
    for factory in _sources(ea):
        group = _group(factory)
        if not group or (resume and group["resume"] != hex(resume)):
            continue
        for key in (role,) if role else ("resume", "destroy"):
            if group[key] == hex(ea):
                groups.append(dict(kind="coroutine_" + key + "_candidate", **group))
    if len(groups) == 1:
        return groups[0]
