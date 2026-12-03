"""Identify DOS near and relocated far method-table candidates at constructor stores."""

import ida_bytes
import ida_fixup
import ida_funcs
import ida_segment
import ida_ua
import idautils

from .cpp_rtti import read_bytes, read_pointer


def table_stores():
    """Find immediate table-offset stores in segmented 16-bit code."""
    segments = [ida_segment.getseg(ea) for ea in idautils.Segments()]
    code = {s.sel: s for s in segments if s.type == ida_segment.SEG_CODE}
    data = [s for s in segments if s.type == ida_segment.SEG_DATA]
    if len(data) != 1 or any(s.end_ea - s.start_ea > 65536 for s in code.values()):
        return {}, {}
    data = data[0]
    stores = {}
    for seg in code.values():
        blob = read_bytes(seg.start_ea, seg.end_ea - seg.start_ea) or b""
        i = blob.find(b"\xc7")
        while i != -1:
            ea = seg.start_ea + i
            flags = ida_bytes.get_flags(ea)
            if ida_bytes.is_head(flags) and ida_bytes.is_code(flags):
                insn = ida_ua.insn_t()
                if (
                    ida_ua.decode_insn(insn, ea)
                    and insn.ops[0].type in (ida_ua.o_displ, ida_ua.o_phrase)
                    and insn.ops[1].type == ida_ua.o_imm
                    and insn.ops[1].dtype == ida_ua.dt_word
                ):
                    table = ida_segment.get_segm_base(data) + insn.ops[1].value
                    if data.start_ea <= table and table + 4 <= data.end_ea:
                        stores.setdefault(table, []).append(ea)
            i = blob.find(b"\xc7", i + 1)
    return stores, code


def _segment_fixup(ea):
    fixup = ida_fixup.fixup_data_t()
    return ida_fixup.get_fixup(fixup, ea) and fixup.get_type() == ida_fixup.FIXUP_SEG16


def table_detail(ea, stores, code, offset, limit):
    if ea not in stores:
        return None
    far = _segment_fixup(ea + 2)
    if not far and len(code) != 1:
        return None
    rows = []
    pos = ea
    while len(rows) <= max(2, offset + limit):
        if pos != ea and pos in stores:
            break
        word = read_pointer(pos, 2)
        if word is None or _segment_fixup(pos + 2) != far:
            break
        seg = code.get(read_pointer(pos + 2, 2)) if far else next(iter(code.values()))
        if not seg:
            break
        target = ida_segment.get_segm_base(seg) + word
        if not seg.start_ea <= target < seg.end_ea:
            break
        fn = ida_funcs.get_func(target)
        entry = bool(fn and fn.start_ea == target)
        if not entry and read_bytes(target, 3) not in (
            b"\x55\x8b\xec",
            b"\x55\x89\xe5",
        ):
            break
        row = dict(
            index=len(rows), ea=hex(pos), target=hex(target), function_start=entry
        )
        if far:
            row.update(selector=hex(seg.sel), segment_offset=hex(word))
        rows.append(row)
        pos += 4 if far else 2
    if len(rows) < 2:
        return None
    end = offset + limit
    refs = stores[ea]
    return dict(
        address=hex(ea),
        evidence="far_function_table_candidate"
        if far
        else "near_function_table_candidate",
        slot_encoding="far16:16" if far else "near16",
        slots=rows[offset:end],
        bases=[],
        base_count=0,
        code_references=[dict(ea=hex(ref)) for ref in refs[offset:end]],
        next_offset=end if len(rows) > end or len(refs) > end else None,
    )
