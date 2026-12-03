"""Decode RV64 Itanium adjusting entries at validated virtual method slots."""

import ida_funcs
import ida_ua

from .cpp_rtti import signed_word


def adjusting_entry(address):
    func = ida_funcs.get_func(address)
    if not func or func.start_ea != address:
        return {}

    cursor = address

    def take(mnemonic, *types):
        nonlocal cursor
        ins = ida_ua.insn_t()
        size = ida_ua.decode_insn(ins, cursor)
        if not size or cursor + size > func.end_ea or ins.get_canon_mnem() != mnemonic:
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
        offset = take("ld", reg, mem)
        if not offset or offset.ops[0].reg != scratch or offset.ops[1].reg != scratch:
            return {}
        vcall = signed_word(offset.ops[1].addr, 8)
        if vcall > -24 or vcall % 8:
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
    method = ida_funcs.get_func(target)
    if not method or method.start_ea != target or method.start_ea == address:
        return {}
    return dict(
        thunk=True,
        thunk_target=hex(target),
        thunk_evidence="riscv_instructions",
        **fields,
    )
