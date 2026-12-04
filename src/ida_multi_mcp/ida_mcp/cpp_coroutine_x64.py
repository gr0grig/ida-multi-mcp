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
_FRAME = object()
_CALLEE_SAVED = (3, 5, 12, 13, 14, 15)  # RBX, RBP and R12--R15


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


def _after_initial_suspend(pc, regs, size):
    # GCC -Os releases the factory's temporary reference after the initial
    # resume. Follow the branch that returns the still-live handle.
    dec = _insn(pc)
    if not dec or dec.get_canon_mnem() != "dec":
        return None
    field = dec.ops[0]
    offset = _field(field, field.reg)
    if (
        regs.get(field.reg) is not _FRAME
        or field.dtype != ua.dt_word
        or offset is None
        or not 16 <= offset <= size - 2
    ):
        return None
    branch = _insn(pc + dec.size)
    if (
        branch
        and branch.get_canon_mnem() == "jnz"
        and branch.ops[0].type == ua.o_near
        and pc < branch.ops[0].addr < pc + 128
    ):
        return branch.ops[0].addr


def _factory(ea):
    """Trace the two header words from operator new to the returned frame."""
    regs = {}
    slots = [None, None]
    size = None
    started = False
    pc = ea
    for _ in range(48):
        insn = _insn(pc)
        if not insn:
            return None
        pc += insn.size
        m = insn.get_canon_mnem()
        dst, src = insn.ops[0], insn.ops[1]
        if m == "call":
            if size is not None:
                if (
                    started
                    or dst.type != ua.o_near
                    or slots[0] != dst.addr
                    or not slots[1]
                    or regs.get(RDI) is not _FRAME
                ):
                    return None
                regs = {r: v for r, v in regs.items() if r in _CALLEE_SAVED}
                pc = _after_initial_suspend(pc, regs, size)
                if pc is None:
                    return None
                started = True
                continue
            if not _runtime(dst, "_Znwm"):
                return None
            size = regs.get(RDI)
            if not isinstance(size, int) or size < 16:
                return None
            regs.clear()
            regs[RAX] = _FRAME
        elif m in ("ret", "retn"):
            if (
                size
                and regs.get(RAX) is _FRAME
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
                if value is _FRAME and (
                    m != "mov" or dst.dtype != ua.dt_qword or src.dtype != ua.dt_qword
                ):
                    value = None
                if m in ("movhps", "punpcklqdq"):
                    value = (regs.get(dst.reg), value)
                if ua.get_dtype_size(dst.dtype) not in (4, 8, 16):
                    return None
                if isinstance(value, int) and dst.dtype == ua.dt_dword:
                    value &= 0xFFFFFFFF
                regs[dst.reg] = value
            elif size:
                if regs.get(dst.reg) is not _FRAME:
                    return None
                offset = _field(dst, dst.reg)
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


def _sized_delete(insn, size):
    if not insn or insn.get_canon_mnem() != "mov":
        return False
    dst, src = insn.ops[0], insn.ops[1]
    if (
        dst.type != ua.o_reg
        or dst.reg != RSI
        or dst.dtype != ua.dt_dword
        or src.type != ua.o_imm
        or src.value != size
    ):
        return False
    jump = _insn(insn.ea + insn.size)
    return bool(
        jump and jump.get_canon_mnem() == "jmp" and _runtime(jump.ops[0], "_ZdlPvm")
    )


def _destroy(resume, destroy, size):
    insn = _insn(destroy)
    if not insn:
        return None
    dst, src = insn.ops[0], insn.ops[1]
    if _sized_delete(insn, size):
        return "sized_delete", None
    following = _insn(destroy + insn.size)
    if not following:
        return None
    if (
        insn.get_canon_mnem() == "movzx"
        and dst.type == ua.o_reg
        and dst.reg == RAX
        and src.dtype == ua.dt_word
    ):
        state = _field(src, RDI)
        if state is None or not 16 <= state <= size - 2:
            return None
        bit, one = following.ops[0], following.ops[1]
        if (
            following.get_canon_mnem() != "or"
            or bit.type != ua.o_reg
            or bit.reg != RAX
            or bit.dtype != ua.dt_dword
            or one.type != ua.o_imm
            or one.value != 1
        ):
            return None
        write = _insn(following.ea + following.size)
        if not (
            write
            and write.get_canon_mnem() == "mov"
            and _field(write.ops[0], RDI) == state
            and write.ops[0].dtype == ua.dt_word
            and write.ops[1].type == ua.o_reg
            and write.ops[1].reg == RAX
        ):
            return None
        if any(
            _sized_delete(step, size)
            for step in _reachable(destroy, [write.ea + write.size])
        ):
            return "state_bit_and_sized_delete", state
        return None
    if following.get_canon_mnem() != "jmp":
        return None
    target = following.ops[0]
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
        (first.get_canon_mnem(), src.dtype)
        not in (("movzx", ua.dt_word), ("mov", ua.dt_dword))
        or dst.type != ua.o_reg
        or dst.reg != RAX
        or _field(src, RDI) != state
    ):
        return None
    else:
        test = _insn(pc)
        if (
            test
            and test.get_canon_mnem() == "mov"
            and test.ops[0].type == ua.o_reg
            and test.ops[0].reg not in (RAX, RDI)
            and test.ops[0].dtype == ua.dt_qword
            and test.ops[1].type == ua.o_reg
            and test.ops[1].reg == RDI
        ):
            pc += test.size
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
    for insn in _reachable(resume, pending):
        pc = insn.ea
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
        if (
            m == "xor"
            and dst.type == src.type == ua.o_reg
            and dst.reg == src.reg
            and dst.dtype in (ua.dt_dword, ua.dt_qword)
        ):
            store = _insn(pc + insn.size)
            if (
                store
                and store.get_canon_mnem() == "mov"
                and _field(store.ops[0], RDI) == 0
                and store.ops[0].dtype == ua.dt_qword
                and store.ops[1].type == ua.o_reg
                and store.ops[1].reg == dst.reg
                and dst.reg != RDI
            ):
                return pc + insn.size
    return None


def _group(ea):
    parts = _factory(ea)
    if not parts:
        from .cpp_coroutine_spill import group

        return group(ea)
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
