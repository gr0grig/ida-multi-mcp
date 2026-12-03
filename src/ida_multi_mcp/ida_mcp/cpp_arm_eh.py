"""Read the AArch32 EHABI index and GNU C++ language-specific data in an ELF IDB."""

from struct import iter_unpack

import ida_idaapi
import ida_name
import ida_segment
import idautils

from .cpp_eh_index import Reader, compact_scopes, indexed_evidence
from .cpp_rtti import InvalidLayout, read_bytes, read_pointer


def _prel31(place, word):
    displacement = word & 0x7FFFFFFF
    if displacement & 0x40000000:
        displacement -= 0x80000000
    return (place + displacement) & 0xFFFFFFFF


def _index_ranges():
    first = ida_name.get_name_ea(ida_idaapi.BADADDR, "__exidx_start")
    last = ida_name.get_name_ea(ida_idaapi.BADADDR, "__exidx_end")
    ranges = []
    for address in idautils.Segments():
        seg = ida_segment.getseg(address)
        lo, hi = seg.start_ea, seg.end_ea
        name = ida_segment.get_segm_name(seg)
        if lo <= first < last <= hi:
            lo, hi = first, last
        elif name == ".except_unordered":
            # Picolibc aligns __exidx_start inside the output section.
            if (hi - lo) % 8 == 4 and lo % 8 == 4 and read_pointer(lo, 4) == 0:
                lo += 4
        elif name != ".ARM.exidx" and not name.startswith(".ARM.exidx."):
            continue
        if lo % 4 == 0 and hi > lo and (hi - lo) % 8 == 0:
            ranges.append((lo, hi))
    return ranges


def is_index_address(ea):
    return any(lo <= ea < hi and (ea - lo) % 8 == 0 for lo, hi in _index_ranges())


def _word(ea):
    value = read_pointer(ea, 4)
    if value is None:
        raise InvalidLayout("Unavailable ARM unwind word")
    return value


def _start(entry):
    word = _word(entry)
    if word & 0x80000000:
        raise InvalidLayout("Invalid ARM unwind range reference")
    return _prel31(entry, word) & ~1


def _row(entry, hi):
    start = _start(entry)
    end = _start(entry + 8) if entry + 8 < hi else None
    if end is not None and end <= start:
        raise InvalidLayout("Unordered ARM unwind ranges")
    row = dict(
        address=hex(entry),
        evidence="arm_ehabi",
        range_start=hex(start),
        next_range_start=hex(end) if end is not None else None,
    )
    word = _word(entry + 4)
    if word == 1:
        return dict(row, model="cantunwind"), None
    inline = bool(word & 0x80000000)
    location = entry + 4 if inline else _prel31(entry + 4, word)
    if location % 4:
        raise InvalidLayout("Misaligned ARM exception table")
    head = word if inline else _word(location)
    if not inline:
        row["extab"] = hex(location)
    if head & 0x80000000:
        index = head >> 24
        if index not in (0x80, 0x81, 0x82) or (inline and index != 0x80):
            raise InvalidLayout("Unsupported ARM compact personality")
        row.update(model="compact", personality_index=index - 0x80, inline=inline)
        return row, location
    personality = _prel31(location, head) & ~1
    seg = ida_segment.getseg(personality)
    if not seg or not (
        seg.perm & ida_segment.SEGPERM_EXEC
        or seg.type in (ida_segment.SEG_CODE, ida_segment.SEG_XTRN)
    ):
        raise InvalidLayout("Invalid ARM unwind personality address")
    name = ida_name.get_ea_name(personality)
    return dict(
        row, model="generic", personality=hex(personality), personality_name=name
    ), location


def _record_end(location, ranges):
    seg = ida_segment.getseg(location)
    if not seg:
        raise InvalidLayout("Unmapped ARM exception table")
    end = min(seg.end_ea, location + 65536)
    # Extab entries can be shared or placed in a different order than their code.
    for lo, hi in ranges:
        if hi - lo > 8 * 1024 * 1024:
            raise InvalidLayout("ARM exception index exceeds the detail scan budget")
        data = read_bytes(lo, hi - lo)
        if data is None:
            raise InvalidLayout("Unavailable ARM exception index")
        for i, (_, word) in enumerate(iter_unpack("<II", data)):
            if word != 1 and not word & 0x80000000:
                other = _prel31(lo + i * 8 + 4, word)
                if location < other < end:
                    end = other
    return end


def _handler_type(slot, parser):
    word = _word(slot)
    if not word:
        return dict(kind="catch_all")
    relative = (slot + word) & 0xFFFFFFFF
    candidates = {}
    for encoding, td in (
        ("absolute", word),
        ("relative", relative),
        ("indirect_relative", read_pointer(relative, 4)),
    ):
        if not td or td % 4:
            continue
        try:
            name, raw, kind = parser.itanium.type_header(td)
        except InvalidLayout:
            continue
        candidates[td] = dict(
            kind="catch",
            type_descriptor=hex(td),
            type_name=name,
            raw_name=raw,
            type_kind=kind,
            reference=encoding,
        )
    if len(candidates) == 1:
        return next(iter(candidates.values()))
    return dict(kind="catch", type_slot=hex(slot), encoded_reference=hex(word))


def _actions(site_end, offset, types_end, record_end, parser):
    pos = site_end + offset - 1
    stop = types_end if types_end is not None else record_end
    actions = []
    seen = set()
    while pos not in seen and len(seen) < 64:
        if not site_end <= pos < stop:
            raise InvalidLayout("ARM exception action outside its table")
        seen.add(pos)
        r = Reader(pos, stop)
        selector = r.leb(signed=True)
        displacement_ea = r.pos
        delta = r.leb(signed=True)
        if selector > 0:
            if types_end is None or types_end - 4 * selector < site_end:
                raise InvalidLayout("Invalid ARM catch type index")
            action = _handler_type(types_end - 4 * selector, parser)
        elif selector == 0:
            action = dict(kind="cleanup")
        else:
            action = dict(kind="exception_specification")
        actions.append(dict(selector=selector, **action))
        if not delta:
            return actions
        pos = displacement_ea + delta
    raise InvalidLayout("Cyclic or overlong ARM exception action chain")


def _sites(lsda, end, base, code_end, offset, limit, parser):
    r = Reader(lsda, end)
    if r.integer(1) != 0xFF:
        raise InvalidLayout("Unsupported explicit landing-pad base")
    typ = r.integer(1)
    types_end = None
    if typ != 0xFF:
        if typ not in (0, 0x90):
            raise InvalidLayout("Unsupported ARM C++ type-table encoding")
        disp = r.leb()
        types_end = r.pos + disp
        if types_end > end:
            raise InvalidLayout("ARM catch type table exceeds its record")
    encoding = r.integer(1)
    if encoding not in (1, 2, 3):
        raise InvalidLayout("Unsupported ARM call-site encoding")
    length = r.leb()
    site_end = r.pos + length
    if site_end > (types_end if types_end is not None else end):
        raise InvalidLayout("Invalid ARM call-site length")
    sites = []
    r.end = site_end
    index = 0
    while r.pos < site_end:
        fields = [
            r.leb() if encoding == 1 else r.integer(2 if encoding == 2 else 4)
            for _ in range(3)
        ]
        start, size, pad = fields
        action = r.leb()
        if base + start + size > code_end or (pad and base + pad >= code_end):
            raise InvalidLayout("ARM call site or landing pad exceeds its code range")
        if offset <= index < offset + limit:
            handlers = (
                _actions(site_end, action, types_end, end, parser)
                if action
                else ([dict(kind="cleanup")] if pad else [])
            )
            sites.append(
                dict(
                    index=index,
                    start=hex(base + start),
                    end=hex(base + start + size),
                    landing_pad=hex(base + pad) if pad else None,
                    actions=handlers,
                )
            )
        index += 1
        if index > 4096:
            raise InvalidLayout("ARM call-site limit exceeded")
    return dict(
        call_sites=sites,
        call_site_count=index,
        next_offset=offset + limit if index > offset + limit else None,
    )


def _landing(place, word, base, code_end):
    target = _prel31(place, word)
    if not base <= (target & ~1) < code_end:
        raise InvalidLayout("Compact landing pad outside its code range")
    return hex(target & ~1)


def _detail(entry, hi, ranges, parser, offset, limit):
    row, location = _row(entry, hi)
    row["next_offset"] = None
    if location is None:
        return row
    generic = row["model"] == "generic"
    if (
        generic
        and row["personality_name"].lstrip("._").split("@")[0] != "gxx_personality_v0"
    ):
        return row
    inline = row.get("inline", False)
    end = location + 4 if inline else _record_end(location, ranges)
    r = Reader(location + (4 if generic else 0), end)
    header = r.integer(4)
    short = not generic and row["personality_index"] == 0
    prefix = header.to_bytes(4, "big")
    opcodes = bytearray(prefix[1:] if short or generic else prefix[2:])
    extra = 0 if short else prefix[0] if generic else prefix[1]
    for _ in range(extra):
        opcodes.extend(r.integer(4).to_bytes(4, "big"))
    row["unwind_bytes"] = opcodes.hex()
    if inline:
        return row
    base = int(row["range_start"], 16)
    seg = ida_segment.getseg(base)
    code_end = (
        int(row["next_range_start"], 16)
        if row["next_range_start"]
        else (seg.end_ea if seg else base)
    )
    try:
        if generic:
            row["lsda"] = hex(r.pos)
            row.update(_sites(r.pos, end, base, code_end, offset, limit, parser))
        else:
            row.update(
                compact_scopes(
                    r,
                    row["personality_index"],
                    base,
                    code_end,
                    offset,
                    limit,
                    parser,
                    landing=_landing,
                    handler_type=_handler_type,
                )
            )
    except InvalidLayout as exc:
        row["lsda_error" if generic else "scope_error"] = str(exc)
    return row


def evidence(parser, addr, start, count, limit, offset):
    return indexed_evidence(
        parser,
        addr,
        start,
        count,
        limit,
        offset,
        ranges=_index_ranges(),
        row_for=_row,
        detail=_detail,
        start_for=_start,
    )
