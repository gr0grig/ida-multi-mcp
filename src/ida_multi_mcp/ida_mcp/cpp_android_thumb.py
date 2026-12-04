"""Read Thumb throw sites in called code for which IDA did not create a function."""

from collections import defaultdict

import ida_bytes
import ida_funcs
import ida_name
import ida_segment
import ida_ua as ua
import idautils
import idc

from .cpp_android_runtime import runtime
from .cpp_rtti import read_pointer


def _called_start(ea):
    return any(
        (insn := idautils.DecodeInstruction(ref))
        and insn.get_canon_mnem() in ("BL", "BLX")
        for ref in idautils.CodeRefsTo(ea, False)
    )


def _immutable_word(ea):
    seg = ida_segment.getseg(ea)
    if seg and (
        not seg.perm & ida_segment.SEGPERM_WRITE
        or ida_segment.get_segm_name(seg) in (".got", ".data.rel.ro")
    ):
        return read_pointer(ea, 4)
    return None


def throw_sites(start, parser, offset, limit):
    """Follow short forward paths from a called Thumb prologue to a known noreturn helper."""
    if idc.get_sreg(start, "T") != 1 or not _called_start(start):
        return None
    # Thumb PUSH with LR saved. Refuse interior addresses and tail entries.
    if ida_bytes.get_word(start) & 0xFF00 != 0xB500:
        return None
    pending = [(start + 2, {})]
    calls, arguments, targets = {}, defaultdict(list), {}
    budget = 96
    while pending:
        pc, regs = pending.pop()
        while True:
            budget -= 1
            if (
                budget < 0
                or not start < pc < start + 192
                or ida_funcs.get_func(pc)
                or not ida_bytes.is_code(ida_bytes.get_flags(pc))
                or _called_start(pc)
            ):
                return None
            insn = idautils.DecodeInstruction(pc)
            if not insn:
                return None
            m = insn.get_canon_mnem()
            dst, src, third = insn.ops[0], insn.ops[1], insn.ops[2]
            after = pc + insn.size
            if m in ("BL", "BLX") and dst.type == ua.o_near:
                dest = dst.addr & ~1
                if dest not in calls:
                    calls[dest] = runtime(dest)
                helper = calls[dest]
                if helper and helper["kind"] == "throw":
                    targets[pc] = (dest, helper)
                    arguments[pc].append((regs.get(1), regs.get(2)))
                    break
                for r in (0, 1, 2, 3, 12):
                    regs.pop(r, None)
            elif m in ("CBZ", "CBNZ") and src.type == ua.o_near and after <= src.addr:
                pending.append((src.addr, regs.copy()))
            elif (
                m == "B"
                and insn.size == 2
                and ida_bytes.get_word(pc) & 0xF800 == 0xE000
                and dst.type == ua.o_near
                and dst.addr >= after
            ):
                after = dst.addr
            elif m == "MOV" and dst.type == ua.o_reg and dst.reg < 13:
                regs[dst.reg] = (
                    src.value
                    if src.type == ua.o_imm
                    else regs.get(src.reg)
                    if src.type == ua.o_reg
                    else None
                )
            elif m == "ADD" and dst.type == ua.o_reg and dst.reg < 13:
                value = regs.get(dst.reg)
                regs[dst.reg] = (
                    ((value + pc + 4) & 0xFFFFFFFF)
                    if (
                        value is not None
                        and src.type == ua.o_reg
                        and src.reg == 15
                        and third.type == ua.o_void
                    )
                    else None
                )
            elif m == "LDR" and dst.type == ua.o_reg and dst.reg < 13:
                if src.type == ua.o_mem:
                    regs[dst.reg] = _immutable_word(src.addr)
                elif (
                    src.type == ua.o_displ
                    and src.reg in regs
                    and regs[src.reg] is not None
                    and ida_bytes.get_word(pc) & 0xF800 == 0x6800
                ):
                    regs[dst.reg] = _immutable_word(
                        (regs[src.reg] + src.addr) & 0xFFFFFFFF
                    )
                else:
                    regs.pop(dst.reg, None)
            elif (
                m == "STR"
                and insn.size == 2
                and ida_bytes.get_word(pc) & 0xF800 == 0x6000
            ):
                pass  # A non-writeback word store preserves the argument registers.
            else:
                return None
            pc = after

    observations = []
    for pc, paths in sorted(arguments.items()):
        dest, helper = targets[pc]
        row = dict(
            ea=hex(pc), target=hex(dest), symbol=ida_name.get_ea_name(dest), **helper
        )
        types = {td for td, _ in paths}
        if None not in types and 0 not in types and len(types) <= 8:
            named = [parser.itanium.exception_type(td) for td in sorted(types)]
            if all(t.get("type_evidence") == "type_info" for t in named):
                if len(named) == 1:
                    row.update(named[0])
                else:
                    row["type_candidates"] = named
        dtors = {dt for _, dt in paths}
        if len(dtors) == 1:
            val = dtors.pop()
            if val == 0:
                row["destructor"] = None
            elif val is not None:
                fn = ida_funcs.get_func(val & ~1)
                if fn and fn.start_ea == val & ~1:
                    row["destructor"] = hex(fn.start_ea)
        observations.append(row)
    if observations:
        return dict(
            address=hex(start),
            recognized=True,
            role=None,
            function_bounds_evidence="called_thumb_throw_paths",
            observations=observations[offset : offset + limit],
            total=len(observations),
            next_offset=offset + limit if len(observations) > offset + limit else None,
        )
