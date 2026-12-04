"""Instruction evidence for x86-64 coroutine frames spilled across a control-flow join."""

import ida_funcs
import ida_idp
import ida_ua as ua

from .cpp_coroutine_x64 import RAX, RDI, RSP, _field, _insn, _reachable, _runtime


def _reg(op, reg, dtype=ua.dt_qword):
    return op.type == ua.o_reg and op.reg == reg and op.dtype == dtype


def _imm(op, value):
    return op.type == ua.o_imm and op.value == value


def _stack(insn, op):
    # x86 SIB with no index and RSP as its base.
    if (
        op.type in (ua.o_phrase, ua.o_displ)
        and op.specflag1 == 1
        and op.specflag2 == 0x24
        and op.reg == RSP
        and not insn.insnpref & 2  # REX.X turns the no-index SIB field into R12.
    ):
        return op.addr
    return None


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


def _stack_frame(ea):
    insn = _insn(ea)
    if (
        insn
        and insn.get_canon_mnem() == "sub"
        and _reg(insn.ops[0], RSP)
        and insn.ops[1].type == ua.o_imm
        and 8 <= insn.ops[1].value <= 0x10000
    ):
        return insn


def _return_spills(ea, start, frame, stack_size):
    """Follow all direct paths from header initialization to a returned frame spill."""
    owner = ida_funcs.get_func(ea)
    pending = [(start, frozenset(), True)]
    seen = set()
    loads = set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        pc, saved, frame_live = path
        if not owner or not owner.contains(pc) or len(seen) > 256:
            return None
        insn = _insn(pc)
        if not insn:
            return None
        m = insn.get_canon_mnem()
        dst, src = insn.ops[0], insn.ops[1]
        following = _next(insn)
        if m in ("jmp", "jz", "jnz"):
            # Reject loops, indirect jumps and edges leaving this factory.
            if dst.type != ua.o_near or dst.addr <= pc:
                return None
            pending.append((dst.addr, saved, frame_live))
            if m == "jmp":
                continue
        elif (
            m == "mov"
            and _reg(dst, RAX)
            and _stack(insn, src) in saved
            and src.dtype == ua.dt_qword
        ):
            restore = _insn(following)
            if (
                restore
                and restore.get_canon_mnem() == "add"
                and _reg(restore.ops[0], RSP)
                and _imm(restore.ops[1], stack_size)
            ):
                last = _insn(_next(restore))
                if last and last.get_canon_mnem() == "vzeroupper":
                    last = _insn(_next(last))
                if (
                    last
                    and owner.contains(last.ea)
                    and last.get_canon_mnem() in ("ret", "retn")
                ):
                    loads.add(pc)
                    continue
            if frame == RAX:
                frame_live = False
        elif m in ("mov", "lea", "movzx", "vmovups", "xor"):
            if _reg(src, RSP) or (m == "lea" and _stack(insn, src) is not None):
                return (
                    None  # An escaped stack address could overwrite the saved handle.
                )
            if dst.type == ua.o_reg:
                if dst.reg == RSP or dst.reg == ida_idp.str2reg("spl"):
                    return None
                if dst.reg == frame or dst.dtype == ua.dt_byte:
                    frame_live = False
            elif (
                dst.type in (ua.o_phrase, ua.o_displ)
                and dst.reg == RSP
                and _stack(insn, dst) is None
            ):
                return None  # An indexed stack write may overlap a saved handle.
            elif (offset := _stack(insn, dst)) is not None:
                width = ua.get_dtype_size(dst.dtype)
                if width <= 0 or offset + width > stack_size:
                    return None
                saved = frozenset(
                    s for s in saved if s + 8 <= offset or offset + width <= s
                )
                if m == "mov" and frame_live and width == 8 and _reg(src, frame):
                    saved = saved | {offset}
        elif m not in ("test", "vzeroupper"):
            return None
        pending.append((following, saved, frame_live))
    return sorted(loads) or None


def _allocated_frame(ea):
    prologue = _stack_frame(ea)
    if not prologue:
        return None
    pc = _next(prologue)
    for _ in range(8):
        insn = _insn(pc)
        if not insn:
            return None
        if insn.get_canon_mnem() != "mov" or _stack(insn, insn.ops[0]) is None:
            break
        pc = _next(insn)
    path = _sequence(
        pc, "xor", "test", "jnz", "mov", "call", "mov", "jmp", "mov", "mov"
    )
    if not path:
        return None
    zero, test, branch, arg, alloc, save, jump, other, reload = path
    spill = _stack(save, save.ops[0])
    size = arg.ops[1].value
    if not (
        all(_reg(op, RAX, ua.dt_dword) for op in (zero.ops[0], zero.ops[1]))
        and all(
            _reg(op, ida_idp.str2reg("al"), ua.dt_byte)
            for op in (test.ops[0], test.ops[1])
        )
        and branch.ops[0].type == jump.ops[0].type == ua.o_near
        and branch.ops[0].addr == other.ea
        and jump.ops[0].addr == reload.ea
        and _reg(arg.ops[0], RDI, ua.dt_dword)
        and arg.ops[1].type == ua.o_imm
        and 24 <= size <= 0xFFFFFFFF
        and _runtime(alloc.ops[0], "_Znwm")
        and spill is not None
        and spill + 8 <= prologue.ops[1].value
        and _stack(other, other.ops[0]) == _stack(reload, reload.ops[1]) == spill
        and save.ops[0].dtype
        == other.ops[0].dtype
        == reload.ops[1].dtype
        == ua.dt_qword
        and _reg(save.ops[1], RAX)
        and _imm(other.ops[1], 0)
        and reload.ops[0].type == ua.o_reg
        and reload.ops[0].dtype == ua.dt_qword
        and reload.ops[0].reg != RSP
    ):
        return None
    frame = reload.ops[0].reg
    pc = _next(reload)
    pointers = {}
    slots = []
    for _ in range(5):
        insn = _insn(pc)
        if not insn:
            return None
        pc = _next(insn)
        dst, src = insn.ops[0], insn.ops[1]
        if (
            insn.get_canon_mnem() == "lea"
            and dst.type == ua.o_reg
            and dst.dtype == ua.dt_qword
            and dst.reg not in (frame, RSP)
            and src.type == ua.o_mem
        ):
            pointers[dst.reg] = src.addr
            continue
        if insn.get_canon_mnem() != "mov" or dst.dtype != ua.dt_qword:
            return None
        off = _field(dst, frame)
        if len(slots) == 2:
            if off is not None and 16 <= off <= size - 8 and _reg(src, frame):
                returned = _return_spills(ea, pc, frame, prologue.ops[1].value)
                if returned is not None:
                    return size, off, alloc.ea, slots, returned
            return None
        if src.type == ua.o_imm:
            addr = src.value
        elif src.type == ua.o_reg and src.dtype == ua.dt_qword:
            addr = pointers.get(src.reg)
        else:
            return None
        target = ida_funcs.get_func(addr) if addr else None
        if (
            off != 8 * len(slots)
            or not target
            or target.start_ea != addr
            or not _insn(addr)
        ):
            return None
        slots.append((addr, insn.ea))


def _helper_body(ea, self_offset):
    prologue = _stack_frame(ea)
    if prologue:
        prefix = _sequence(_next(prologue), "mov", "lea")
        if prefix:
            save, address = prefix
            spill = _stack(save, save.ops[0])
            if (
                spill is not None
                and spill + 8 <= prologue.ops[1].value
                and save.ops[0].dtype == ua.dt_qword
                and _reg(save.ops[1], RDI)
                and _reg(address.ops[0], RAX)
                and _field(address.ops[1], RDI) == self_offset
            ):
                return _next(address)


def group(ea):
    allocation = _allocated_frame(ea)
    if not allocation:
        return None
    size, self_offset, alloc, slots, returned = allocation
    (resume, write_resume), (destroy, write_destroy) = slots
    if len({ea, resume, destroy}) != 3:
        return None
    pc = _helper_body(destroy, self_offset)
    gate = _sequence(pc, "cmp", "jz", "cmp") if pc else None
    if not gate:
        return None
    header, completed, state_test = gate
    state = _field(state_test.ops[0], RDI)
    if not (
        _field(header.ops[0], RDI) == 0
        and header.ops[0].dtype == ua.dt_qword
        and _imm(header.ops[1], 0)
        and completed.ops[0].type == ua.o_near
        and state is not None
        and 16 <= state < size
        and not self_offset <= state < self_offset + 8
        and state_test.ops[0].dtype == ua.dt_byte
        and state_test.ops[1].type == ua.o_imm
    ):
        return None

    delete = None
    for insn in _reachable(destroy, [completed.ops[0].addr], preserve_rax=True):
        if (
            insn.get_canon_mnem() != "mov"
            or not _reg(insn.ops[0], RDI)
            or insn.ops[1].dtype != ua.dt_qword
            or _field(insn.ops[1], RAX) != 0
        ):
            continue
        seq = _sequence(_next(insn), "test", "jz")
        if not seq or not all(_reg(op, RDI) for op in (seq[0].ops[0], seq[0].ops[1])):
            continue
        call = _insn(_next(seq[1]))
        if call and call.get_canon_mnem() == "vzeroupper":
            call = _insn(_next(call))
        if (
            call
            and call.get_canon_mnem() == "call"
            and _runtime(call.ops[0], "_ZdlPvm")
        ):
            delete = call.ea
            break
    if delete is None:
        return None

    pc = _helper_body(resume, self_offset)
    scan = _sequence(pc, "movzx", "cmp", "jnz") if pc else None
    if not scan:
        return None
    read, compare, branch = scan
    if not (
        _field(read.ops[1], RDI) == state
        and read.ops[1].dtype == ua.dt_byte
        and read.ops[0].type == ua.o_reg
        and read.ops[0].dtype == ua.dt_dword
        and read.ops[0].reg != RDI
        and _reg(compare.ops[0], read.ops[0].reg, ua.dt_dword)
        and _imm(compare.ops[1], state_test.ops[1].value)
        and branch.ops[0].type == ua.o_near
    ):
        return None
    for insn in _reachable(resume, [branch.ops[0].addr, _next(branch)]):
        if (
            insn.get_canon_mnem() == "mov"
            and _field(insn.ops[0], RDI) == 0
            and insn.ops[0].dtype == ua.dt_qword
            and _imm(insn.ops[1], 0)
        ):
            return dict(
                ramp=hex(ea),
                resume=hex(resume),
                destroy=hex(destroy),
                allocation_size=size,
                allocation_call=hex(alloc),
                return_loads=[hex(site) for site in returned],
                resume_store=hex(write_resume),
                destroy_store=hex(write_destroy),
                self_pointer_offset=self_offset,
                state_offset=state,
                completion_store=hex(insn.ea),
                destroy_call=hex(delete),
                destroy_evidence="frame_self_pointer_delete",
                evidence="coroutine_instructions",
            )
