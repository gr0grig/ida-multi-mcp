"""Decode RV64 and PowerPC64 Itanium adjusting entries at validated method slots."""

import ida_bytes
import ida_segment
import ida_funcs
import ida_ua
import idc

from .cpp_rtti import signed_word


class _Instructions:
    def __init__(self, address, end, ppc64):
        self.cursor = address
        self.end = end
        self.ppc64 = ppc64

    def take(self, mnemonic, *types):
        ins = ida_ua.insn_t()
        size = ida_ua.decode_insn(ins, self.cursor)
        if not size or self.cursor + size > self.end:
            return None
        name = idc.print_insn_mnem(self.cursor) if self.ppc64 else ins.get_canon_mnem()
        if name != mnemonic or [op.type for op in ins.ops if op.type] != list(types):
            return None
        self.cursor += size
        return ins


def _adjustment(stream, src, dest, component):
    """Read dest = src + constant, or dest = src + src->vptr[displacement]."""
    take = stream.take
    reg, mem = ida_ua.o_reg, ida_ua.o_displ
    fixed = take("addi", reg, reg, ida_ua.o_imm)
    if fixed:
        out, base, delta = fixed.ops[0], fixed.ops[1], fixed.ops[2]
        if out.reg == dest and base.reg == src and delta.value:
            return signed_word(delta.value, 8), None
        return None
    load = take("ld", reg, mem)
    if not load or load.ops[1].reg != src or load.ops[1].addr:
        return None
    scratch = load.ops[0].reg
    scratch_regs = (
        range(4, 13) if stream.ppc64 else (5, 6, 7, *range(11, 18), 28, 29, 30, 31)
    )
    if scratch == src or scratch not in scratch_regs:
        return None
    offset = take("lw" if component == 4 else "ld", reg, mem)
    if not offset or offset.ops[1].reg != scratch:
        return None
    displacement_reg = offset.ops[0].reg
    if displacement_reg != scratch and (displacement_reg != dest or dest == src):
        return None
    displacement = signed_word(offset.ops[1].addr, 8)
    if displacement > -3 * component or displacement % component:
        return None
    adjust = take("add", reg, reg, reg)
    if (
        not adjust
        or adjust.ops[0].reg != dest
        or {adjust.ops[1].reg, adjust.ops[2].reg} != {src, displacement_reg}
    ):
        return None
    return 0, displacement


def _ppc_return(stream, component):
    """Require the null and adjusted paths to converge at the verified epilogue."""
    reg, imm, cr = ida_ua.o_reg, ida_ua.o_imm, ida_ua.o_idpspec3
    take = stream.take
    copy = take("mr", reg, reg)
    source = 3
    if copy:
        source = copy.ops[0].reg
        if not 4 <= source <= 12 or copy.ops[1].reg != 3:
            return None
    initial_zero = take("li", reg, imm)
    dest = 3
    if initial_zero:
        # GCC 4.1 builds the result in r0 and moves it to r3 at the join.
        dest = initial_zero.ops[0].reg
        if copy or dest != 0 or initial_zero.ops[1].value:
            return None
    cmp = take("cmpdi", cr, reg, imm) or take("cmpldi", cr, reg, imm)
    if not cmp or cmp.ops[1].reg != 3 or cmp.ops[2].value:
        return None
    zero = take("li", reg, imm)
    if zero and (
        initial_zero or source == 3 or zero.ops[0].reg != 3 or zero.ops[1].value
    ):
        return None
    branch = take("beq", cr, ida_ua.o_near)
    if not branch:
        return None
    # The branch must test the equality bit in the condition field set by the comparison.
    bf = (ida_bytes.get_dword(cmp.ea) >> 23) & 7
    if (ida_bytes.get_dword(branch.ea) >> 16) & 31 != 4 * bf + 2:
        return None
    result = _adjustment(stream, source, dest, component)
    if not result:
        return None
    skip = take("b", ida_ua.o_near)
    if branch.ops[1].addr != stream.cursor:
        return None
    if initial_zero:
        move = take("mr", reg, reg)
        if skip or not move or move.ops[0].reg != 3 or move.ops[1].reg != dest:
            return None
    if skip:
        zero = take("li", reg, imm)
        if (
            not zero
            or zero.ops[0].reg != 3
            or zero.ops[1].value
            or skip.ops[0].addr != stream.cursor
        ):
            return None
    return result


def adjusting_entry(address, component, ppc64, *, follow=True):
    # A validated RTTI slot can reference code for which IDA never created a function.
    chunk = ida_funcs.get_fchunk(address)
    segment = ida_segment.getseg(address)
    alignment = 4 if ppc64 else 2
    if not segment or address % alignment or (chunk and chunk.start_ea != address):
        return {}
    stream = _Instructions(address, chunk.end_ea if chunk else segment.end_ea, ppc64)
    take = stream.take
    receiver = 3 if ppc64 else 10
    frame = None
    save = take("mflr", ida_ua.o_reg, ida_ua.o_idpspec0) if ppc64 else None
    if save:
        from .cpp_ppc64 import saved_lr_frame

        frame = saved_lr_frame(save, take)
        if frame is None:
            return {}
    start = stream.cursor
    adjustment = _adjustment(stream, receiver, receiver, component)
    if not adjustment and (not frame or stream.cursor != start):
        return {}
    fields = dict(this_adjustment=adjustment[0] if adjustment else 0)
    if adjustment and adjustment[1] is not None:
        fields["vcall_offset"] = adjustment[1]

    jump_op = "j"
    if ppc64:
        jump_op = "bl" if frame else "b"
    jump = take(jump_op, ida_ua.o_near)
    if not jump:
        return {}
    if frame:
        from .cpp_ppc64 import restores_lr

        take("nop")
        start = stream.cursor
        result = _ppc_return(stream, component)
        if result:
            fields.update(return_adjustment=result[0], return_null_preserved=True)
            if result[1] is not None:
                fields["return_vbase_offset"] = result[1]
        elif not adjustment or stream.cursor != start:
            return {}
        if not restores_lr(take, frame):
            return {}
    if ppc64:
        fields["thunk_transfer"] = "call" if frame else "tail_jump"
    target = jump.ops[0].addr
    method = ida_funcs.get_fchunk(target)
    segment = ida_segment.getseg(target)
    if (
        address <= target < stream.cursor
        or target % alignment
        or not segment
        or not segment.perm & ida_segment.SEGPERM_EXEC
        or (method and method.start_ea != target)
        or ida_bytes.is_tail(ida_bytes.get_flags(target))
        or not ida_ua.decode_insn(ida_ua.insn_t(), target)
    ):
        return {}
    if "return_adjustment" in fields:
        fields["implementation_target"] = hex(target)
    elif follow and ppc64 and not frame:
        # GCC can put the result adjustment in a separate helper shared by entry thunks.
        inner = adjusting_entry(target, component, ppc64, follow=False)
        if (
            "return_adjustment" in inner
            and inner["this_adjustment"] == 0
            and "vcall_offset" not in inner
            and int(inner["implementation_target"], 16) != address
        ):
            for key in (
                "return_adjustment",
                "return_vbase_offset",
                "return_null_preserved",
                "implementation_target",
            ):
                if key in inner:
                    fields[key] = inner[key]
    if "return_adjustment" in fields:
        fields["return_adjustment_evidence"] = "ppc64_instructions"
    return dict(
        thunk=True,
        thunk_target=hex(target),
        thunk_evidence="ppc64_instructions" if ppc64 else "riscv_instructions",
        **fields,
    )
