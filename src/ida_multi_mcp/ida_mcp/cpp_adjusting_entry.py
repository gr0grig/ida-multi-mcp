"""Decode RV64 and PowerPC64 Itanium adjusting entries at validated method slots."""

import ida_bytes
import ida_segment
import ida_funcs
import ida_ua
import idc

from .cpp_rtti import signed_word


def adjusting_entry(address, component, ppc64):
    # Relative slots can reference code for which IDA never created a function.
    # An identified RTTI table establishes the entry address; decode without editing the IDB.
    chunk = ida_funcs.get_fchunk(address)
    segment = ida_segment.getseg(address)
    alignment = 4 if ppc64 else 2
    if not segment or address % alignment or (chunk and chunk.start_ea != address):
        return {}
    end = chunk.end_ea if chunk else segment.end_ea
    cursor = address

    def take(mnemonic, *types):
        nonlocal cursor
        ins = ida_ua.insn_t()
        size = ida_ua.decode_insn(ins, cursor)
        if not size or cursor + size > end:
            return None
        name = idc.print_insn_mnem(cursor) if ppc64 else ins.get_canon_mnem()
        if name != mnemonic:
            return None
        if [op.type for op in ins.ops if op.type] != list(types):
            return None
        cursor += size
        return ins

    reg, mem = ida_ua.o_reg, ida_ua.o_displ
    receiver = 3 if ppc64 else 10  # r3 or a0
    frame = None
    save = take("mflr", reg, ida_ua.o_idpspec0) if ppc64 else None
    if save:
        from .cpp_ppc64 import saved_lr_frame

        frame = saved_lr_frame(save, take)
        if frame is None:
            return {}
    fixed = take("addi", reg, reg, ida_ua.o_imm)
    if fixed:
        out, src, delta = fixed.ops[0], fixed.ops[1], fixed.ops[2]
        if out.reg != receiver or src.reg != receiver or not delta.value:
            return {}
        fields = dict(this_adjustment=signed_word(delta.value, 8))
    else:
        load = take("ld", reg, mem)
        if not load or load.ops[1].reg != receiver or load.ops[1].addr:
            return {}
        scratch = load.ops[0].reg
        # The thunk must preserve the return address, receiver and callee-saved registers.
        scratch_regs = (
            range(4, 13) if ppc64 else (5, 6, 7, *range(11, 18), 28, 29, 30, 31)
        )
        if scratch not in scratch_regs:
            return {}
        offset = take("lw" if component == 4 else "ld", reg, mem)
        if not offset or offset.ops[0].reg != scratch or offset.ops[1].reg != scratch:
            return {}
        vcall = signed_word(offset.ops[1].addr, 8)
        if vcall > -3 * component or vcall % component:
            return {}
        adjust = take("add", reg, reg, reg)
        if not adjust or adjust.ops[0].reg != receiver:
            return {}
        if {adjust.ops[1].reg, adjust.ops[2].reg} != {receiver, scratch}:
            return {}
        fields = dict(this_adjustment=0, vcall_offset=vcall)

    jump_op = "j"
    if ppc64:
        jump_op = "bl" if frame else "b"
    jump = take(jump_op, ida_ua.o_near)
    if not jump:
        return {}
    if frame:
        from .cpp_ppc64 import restores_lr

        if not restores_lr(take, frame):
            return {}
    if ppc64:
        fields["thunk_transfer"] = "call" if frame else "tail_jump"
    target = jump.ops[0].addr
    method = ida_funcs.get_fchunk(target)
    segment = ida_segment.getseg(target)
    if (
        address <= target < cursor
        or target % alignment
        or not segment
        or not segment.perm & ida_segment.SEGPERM_EXEC
        or (method and method.start_ea != target)
        or ida_bytes.is_tail(ida_bytes.get_flags(target))
        or not ida_ua.decode_insn(ida_ua.insn_t(), target)
    ):
        return {}
    return dict(
        thunk=True,
        thunk_target=hex(target),
        thunk_evidence="ppc64_instructions" if ppc64 else "riscv_instructions",
        **fields,
    )
