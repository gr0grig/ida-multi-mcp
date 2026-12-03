"""Decode RV64 Itanium adjusting entries at validated virtual method slots."""

import ida_bytes
import ida_segment
import ida_funcs
import ida_ua

from .cpp_rtti import signed_word


def adjusting_entry(address, component):
    # Relative slots can reference code for which IDA never created a function.
    # An identified RTTI table establishes the entry address; decode without editing the IDB.
    chunk = ida_funcs.get_fchunk(address)
    segment = ida_segment.getseg(address)
    if not segment or address & 1 or (chunk and chunk.start_ea != address):
        return {}
    end = chunk.end_ea if chunk else segment.end_ea
    cursor = address

    def take(mnemonic, *types):
        nonlocal cursor
        ins = ida_ua.insn_t()
        size = ida_ua.decode_insn(ins, cursor)
        if not size or cursor + size > end or ins.get_canon_mnem() != mnemonic:
            return None
        if [op.type for op in ins.ops if op.type] != list(types):
            return None
        cursor += size
        return ins

    reg, mem = ida_ua.o_reg, ida_ua.o_displ
    receiver = 10  # a0, the first integer argument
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
        if scratch not in (5, 6, 7, *range(11, 18), 28, 29, 30, 31):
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

    jump = take("j", ida_ua.o_near)
    if not jump:
        return {}
    target = jump.ops[0].addr
    method = ida_funcs.get_fchunk(target)
    segment = ida_segment.getseg(target)
    if (
        address <= target < cursor
        or target & 1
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
        thunk_evidence="riscv_instructions",
        **fields,
    )
