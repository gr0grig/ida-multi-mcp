"""Read the AArch32 EHABI index and GNU C++ language-specific data in an ELF IDB."""

from struct import iter_unpack

import ida_idaapi
import ida_name
import ida_segment
import idautils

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


class _Reader:
    def __init__(self, pos, end):
        self.pos = pos
        self.end = end

    def integer(self, size):
        if self.pos + size > self.end:
            raise InvalidLayout("Truncated ARM exception data")
        value = read_pointer(self.pos, size)
        if value is None:
            raise InvalidLayout("Missing ARM exception data")
        self.pos += size
        return value

    def leb(self, signed=False):
        result = 0
        for shift in range(0, 35, 7):
            byte = self.integer(1)
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return result - (1 << (shift + 7)) if signed and byte & 0x40 else result
        raise InvalidLayout("Overlong ARM exception offset")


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
        r = _Reader(pos, stop)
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
    r = _Reader(lsda, end)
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


def _compact_scopes(r, personality, base, code_end, offset, limit, parser):
    # The low bits of length and relative start encode the descriptor kind.
    width = 4 if personality == 2 else 2
    scopes = []
    count = 0
    while r.pos + 4 <= r.end:
        if _word(r.pos) == 0:
            return dict(
                scopes=scopes,
                scope_count=count,
                next_offset=offset + limit if count > offset + limit else None,
            )
        length, relative = r.integer(width), r.integer(width)
        kind = (length & 1) | ((relative & 1) << 1)
        start = base + (relative & ~1)
        end = start + (length & ~1)
        if end <= start or end > code_end:
            raise InvalidLayout("Invalid compact ARM scope range")
        site = dict(index=count, start=hex(start), end=hex(end))
        emit = offset <= count < offset + limit
        if kind in (0, 1):
            place = r.pos
            pad = r.integer(4)
            if kind == 0:
                if pad & 0x80000000:
                    raise InvalidLayout("Invalid compact cleanup reference")
                site.update(
                    kind="cleanup", landing_pad=_landing(place, pad, base, code_end)
                )
            else:
                type_slot = r.pos
                word = r.integer(4)
                if word == 0xFFFFFFFE:
                    if pad:
                        raise InvalidLayout("Invalid compact propagation barrier")
                    site.update(kind="propagation_barrier")
                else:
                    if word == 0:
                        raise InvalidLayout("Null compact catch descriptor")
                    site.update(
                        landing_pad=_landing(place, pad, base, code_end),
                        by_reference=bool(pad & 0x80000000),
                    )
                    if emit:
                        site.update(
                            dict(kind="catch_all")
                            if word == 0xFFFFFFFF
                            else _handler_type(type_slot, parser)
                        )
        elif kind == 2:
            word = r.integer(4)
            n = word & 0x7FFFFFFF
            if n > (r.end - r.pos) // 4:
                raise InvalidLayout("Truncated compact exception specification")
            site.update(
                kind="exception_specification", type_count=n, type_list=hex(r.pos)
            )
            if emit:
                site["allowed_types"] = [
                    _handler_type(r.pos + 4 * i, parser) for i in range(min(n, limit))
                ]
                if n > limit:
                    site["types_truncated"] = True
            r.pos += 4 * n
            if word & 0x80000000:
                place = r.pos
                pad = r.integer(4)
                if pad & 0x80000000:
                    raise InvalidLayout(
                        "Invalid compact exception specification landing pad"
                    )
                site["landing_pad"] = _landing(place, pad, base, code_end)
        else:
            raise InvalidLayout("Reserved compact ARM scope kind")
        if emit:
            scopes.append(site)
        count += 1
        if count > 4096:
            raise InvalidLayout("ARM compact scope limit exceeded")
    raise InvalidLayout("Unterminated ARM compact descriptor list")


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
    r = _Reader(location + (4 if generic else 0), end)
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
                _compact_scopes(
                    r, row["personality_index"], base, code_end, offset, limit, parser
                )
            )
    except InvalidLayout as exc:
        row["lsda_error" if generic else "scope_error"] = str(exc)
    return row


def evidence(parser, addr, start, count, limit, offset):
    ranges = _index_ranges()
    if addr is None:
        rows = []
        scanned = 0
        for lo, hi in ranges:
            first = lo + max(0, (start - lo + 7) // 8) * 8
            for entry in range(first, hi, 8):
                if scanned == count or len(rows) == limit:
                    return dict(
                        unwind=rows, scanned=scanned, next_start="unwind:" + hex(entry)
                    )
                scanned += 1
                try:
                    row, _ = _row(entry, hi)
                except InvalidLayout as exc:
                    row = dict(address=hex(entry), recognized=False, reason=str(exc))
                rows.append(row)
        return dict(unwind=rows, scanned=scanned, next_start=None)
    try:
        # Exact index addresses take precedence over a lookup by covered instruction.
        for lo, hi in ranges:
            if lo <= addr < hi:
                if (addr - lo) % 8:
                    raise InvalidLayout("Address is inside an ARM index record")
                return dict(
                    recognized=True, **_detail(addr, hi, ranges, parser, offset, limit)
                )
        code = addr & ~1
        seg = ida_segment.getseg(code)
        if seg and seg.perm & ida_segment.SEGPERM_EXEC:
            for lo, hi in ranges:
                left, right = 0, (hi - lo) // 8
                while left < right:
                    mid = (left + right) // 2
                    if _start(lo + 8 * mid) <= code:
                        left = mid + 1
                    else:
                        right = mid
                if left:
                    entry = lo + 8 * (left - 1)
                    if (
                        ida_segment.getseg(_start(entry))
                        and seg.start_ea <= _start(entry) < seg.end_ea
                    ):
                        return dict(
                            recognized=True,
                            **_detail(entry, hi, ranges, parser, offset, limit),
                        )
        raise InvalidLayout("No ARM EHABI range for this address")
    except InvalidLayout as exc:
        return dict(address=hex(addr), recognized=False, reason=str(exc))
