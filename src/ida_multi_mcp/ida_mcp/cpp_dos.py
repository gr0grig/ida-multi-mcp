"""Small-model DOS C++ function-table candidates with near pointers and code references."""

import ida_bytes
import ida_funcs
import ida_segment
import ida_ua
import idautils

from .cpp_rtti import read_bytes, read_pointer


def near_tables():
    """Find word immediates stored into an object in a single-code-segment image."""
    segments = [ida_segment.getseg(ea) for ea in idautils.Segments()]
    code = [s for s in segments if s.type == ida_segment.SEG_CODE]
    data = [s for s in segments if s.type == ida_segment.SEG_DATA]
    if len(code) != 1 or len(data) != 1 or code[0].end_ea - code[0].start_ea > 65536:
        return {}, None
    code, data = code[0], data[0]
    blob = read_bytes(code.start_ea, code.end_ea - code.start_ea) or b""
    stores = {}
    i = blob.find(b"\xc7")
    while i != -1:
        ea = code.start_ea + i
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.is_head(flags) and ida_bytes.is_code(flags):
            insn = ida_ua.insn_t()
            if (
                ida_ua.decode_insn(insn, ea)
                and insn.ops[0].type in (ida_ua.o_displ, ida_ua.o_phrase)
                and insn.ops[1].type == ida_ua.o_imm
            ):
                table = ida_segment.get_segm_base(data) + insn.ops[1].value
                if data.start_ea <= table and table + 4 <= data.end_ea:
                    stores.setdefault(table, []).append(ea)
        i = blob.find(b"\xc7", i + 1)
    return stores, code


def table_detail(ea, stores, code, offset, limit):
    if ea not in stores:
        return None
    rows = []
    pos = ea
    while len(rows) <= max(2, offset + limit):
        if pos != ea and pos in stores:
            break
        word = read_pointer(pos, 2)
        if word is None:
            break
        target = ida_segment.get_segm_base(code) + word
        if not code.start_ea <= target < code.end_ea:
            break
        fn = ida_funcs.get_func(target)
        entry = bool(fn and fn.start_ea == target)
        if not entry and read_bytes(target, 3) not in (
            b"\x55\x8b\xec",
            b"\x55\x89\xe5",
        ):
            break
        rows.append(
            dict(index=len(rows), ea=hex(pos), target=hex(target), function_start=entry)
        )
        pos += 2
    if len(rows) < 2:
        return None
    end = offset + limit
    refs = stores[ea]
    return dict(
        address=hex(ea),
        evidence="near_function_table_candidate",
        slot_encoding="near16",
        slots=rows[offset:end],
        bases=[],
        base_count=0,
        code_references=[dict(ea=hex(ref)) for ref in refs[offset:end]],
        next_offset=end if len(rows) > end or len(refs) > end else None,
    )
