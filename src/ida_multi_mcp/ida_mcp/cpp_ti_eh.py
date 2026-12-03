"""TI C6000 EABI exception index, compact frames and catch/cleanup descriptors."""

from struct import iter_unpack

import ida_ida
import ida_idaapi
import ida_name
import ida_segment
import idautils

from .cpp_eh_index import Reader, compact_scopes, indexed_evidence
from .cpp_rtti import InvalidLayout, read_bytes, read_pointer


def _prel(place, word):
    # C6000 stores a signed displacement in halfwords (SPRAB89B, 11.2).
    return (place + (word << 1)) & 0xFFFFFFFF


def _section(name, stem):
    return name == stem or name.startswith((stem + ":", stem + "."))


def _ranges():
    ranges = []
    for ea in idautils.Segments():
        seg = ida_segment.getseg(ea)
        if _section(ida_segment.get_segm_name(seg), ".c6xabi.exidx"):
            if ea % 4 == 0 and (seg.end_ea - ea) % 8 == 0:
                ranges.append((ea, seg.end_ea))
    return ranges


def is_index_address(ea):
    return any(lo <= ea < hi and (ea - lo) % 8 == 0 for lo, hi in _ranges())


def _word(ea):
    value = read_pointer(ea, 4)
    if value is None:
        raise InvalidLayout("Missing C6000 exception word")
    return value


def _start(entry):
    word = _word(entry)
    if word & 0x80000000:
        raise InvalidLayout("Invalid C6000 function reference")
    return _prel(entry, word)


def _code(ea):
    seg = ida_segment.getseg(ea)
    return seg and seg.perm & ida_segment.SEGPERM_EXEC


def _row(entry, hi):
    start = _start(entry)
    end = _start(entry + 8) if entry + 8 < hi else None
    if end is not None and end <= start:
        raise InvalidLayout("Unordered C6000 exception index")
    word = _word(entry + 4)
    if not _code(start) and not (end is None and word == 1 and _code(start - 1)):
        raise InvalidLayout("C6000 unwind range starts outside code")
    row = dict(
        evidence="ti_c6000_eh",
        address=hex(entry),
        range_start=hex(start),
        next_range_start=hex(end) if end is not None else None,
    )
    if word == 1:
        return dict(row, model="cantunwind"), None
    inline = bool(word & 0x80000000)
    location = entry + 4 if inline else _prel(entry + 4, word)
    if not inline:
        seg = ida_segment.getseg(location)
        if (
            location % 4
            or not seg
            or not _section(ida_segment.get_segm_name(seg), ".c6xabi.extab")
        ):
            raise InvalidLayout("C6000 reference outside an exception table")
        row["extab"] = hex(location)
    head = _word(location)
    if not (head & 0x80000000):
        personality = _prel(location, head)
        if not _code(personality):
            raise InvalidLayout("Invalid C6000 personality address")
        return dict(
            row,
            model="generic",
            personality=hex(personality),
            personality_name=ida_name.get_ea_name(personality),
        ), location
    index = (head >> 24) - 0x80
    if index not in range(5) or (inline and index in (1, 2) and head & 0xFF0000):
        raise InvalidLayout("Invalid C6000 compact personality")
    return dict(row, model="compact", personality_index=index, inline=inline), location


def _record_end(location, ranges):
    end = min(location + 65536, ida_segment.getseg(location).end_ea)
    fmt = ">II" if ida_ida.inf_is_be() else "<II"
    for lo, hi in ranges:
        if hi - lo > 8 * 1024 * 1024:
            raise InvalidLayout("C6000 exception index exceeds detail budget")
        data = read_bytes(lo, hi - lo)
        if data is None:
            raise InvalidLayout("Unavailable C6000 exception index")
        for i, (_, word) in enumerate(iter_unpack(fmt, data)):
            if word != 1 and not (word & 0x80000000):
                ref = _prel(lo + 8 * i + 4, word)
                if location < ref < end:
                    end = ref
    return end


def _static_base():
    names = ("__TI_STATIC_BASE", "__c6xabi_DSBT_BASE", "__C6000_DSBT_BASE")
    for name in names:
        ea = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
        if ea != ida_idaapi.BADADDR:
            return ea
    # IDA can name the address after an overlapping object and retain the linker
    # symbol only as an entry-point alias.
    return next((ea for _, _, ea, name in idautils.Entries() if name in names), None)


def _landing(place, word, base, code_end):
    ea = _prel(place, word)
    if not _code(ea):
        raise InvalidLayout("C6000 landing pad is outside executable code")
    return hex(ea)


def _detail(entry, hi, ranges, parser, offset, limit):
    row, location = _row(entry, hi)
    row["next_offset"] = None
    if location is None or row["model"] != "compact":
        return row
    inline = row["inline"]
    end = location + 4 if inline else _record_end(location, ranges)
    r = Reader(location, end)
    header = r.integer(4)
    index = row["personality_index"]
    prefix = header.to_bytes(4, "big")
    extra = prefix[1] if index in (1, 2) else 0
    data = bytearray(prefix[2:] if index in (1, 2) else prefix[1:])
    for _ in range(extra):
        data.extend(r.integer(4).to_bytes(4, "big"))
    row["unwind_bytes"] = data.hex()
    if index in (3, 4):
        registers = (
            "A15",
            "B15",
            "B14",
            "B13",
            "B12",
            "B11",
            "B10",
            "B3",
            "A14",
            "A13",
            "A12",
            "A11",
            "A10",
        )
        return_code = header & 15
        if return_code >= len(registers):
            raise InvalidLayout("Reserved C6000 return register")
        increment = (header >> 17) & 127
        row["frame"] = dict(
            restore_sp_from_fp=increment == 127,
            stack_increment=None if increment == 127 else increment * 8,
            saved_register_mask=hex((header >> 4) & 0x1FFF),
            return_register=registers[return_code],
        )
    if inline:
        return row
    module_base = _static_base()

    def handler(slot, parser):
        encoded = _word(slot)
        item = dict(
            kind="catch",
            reference="static_base_relative",
            type_slot=hex(slot),
            encoded_reference=hex(encoded),
        )
        if module_base is not None:
            td = (module_base + encoded) & 0xFFFFFFFF
            try:
                name, raw, kind = parser.itanium.type_header(td)
            except InvalidLayout:
                return item
            item.update(
                type_name=name, raw_name=raw, type_kind=kind, type_descriptor=hex(td)
            )
        return item

    base = int(row["range_start"], 16)
    code_end = (
        int(row["next_range_start"], 16)
        if row["next_range_start"]
        else ida_segment.getseg(base).end_ea
    )
    try:
        row.update(
            compact_scopes(
                r,
                index,
                base,
                code_end,
                offset,
                limit,
                parser,
                landing=_landing,
                handler_type=handler,
                zero_type_allowed=True,
            )
        )
    except InvalidLayout as exc:
        row["scope_error"] = str(exc)
    return row


def evidence(parser, addr, start, count, limit, offset):
    return indexed_evidence(
        parser,
        addr,
        start,
        count,
        limit,
        offset,
        ranges=_ranges(),
        row_for=_row,
        detail=_detail,
        start_for=_start,
    )
