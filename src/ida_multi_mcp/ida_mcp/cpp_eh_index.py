"""Index lookup and compact exception scopes shared by ARM EHABI and TI C6000 EABI."""

import ida_segment

from .cpp_rtti import InvalidLayout, read_pointer


class Reader:
    def __init__(self, pos, end):
        self.pos = pos
        self.end = end

    def integer(self, size):
        if self.pos + size > self.end:
            raise InvalidLayout("Truncated exception data")
        value = read_pointer(self.pos, size)
        if value is None:
            raise InvalidLayout("Missing exception data")
        self.pos += size
        return value

    def leb(self, signed=False):
        result = 0
        for shift in range(0, 35, 7):
            byte = self.integer(1)
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return result - (1 << (shift + 7)) if signed and byte & 0x40 else result
        raise InvalidLayout("Overlong exception offset")


def compact_scopes(
    r,
    personality,
    base,
    code_end,
    offset,
    limit,
    parser,
    *,
    landing,
    handler_type,
    zero_type_allowed=False,
):
    # The low bits of length and relative start encode the descriptor kind.
    width = 4 if personality == 2 else 2
    scopes = []
    count = 0
    while r.pos + 4 <= r.end:
        if read_pointer(r.pos, 4) == 0:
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
            raise InvalidLayout("Invalid compact scope range")
        site = dict(index=count, start=hex(start), end=hex(end))
        emit = offset <= count < offset + limit
        if kind in (0, 1):
            place = r.pos
            pad = r.integer(4)
            if kind == 0:
                if pad & 0x80000000:
                    raise InvalidLayout("Invalid compact cleanup reference")
                site.update(
                    kind="cleanup", landing_pad=landing(place, pad, base, code_end)
                )
            else:
                type_slot = r.pos
                word = r.integer(4)
                if word == 0xFFFFFFFE:
                    if pad:
                        raise InvalidLayout("Invalid compact propagation barrier")
                    site.update(kind="propagation_barrier")
                else:
                    if word == 0 and not zero_type_allowed:
                        raise InvalidLayout("Null compact catch descriptor")
                    site.update(
                        landing_pad=landing(place, pad, base, code_end),
                        by_reference=bool(pad & 0x80000000),
                    )
                    if emit:
                        site.update(
                            dict(kind="catch_all")
                            if word == 0xFFFFFFFF
                            else handler_type(type_slot, parser)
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
                    handler_type(r.pos + 4 * i, parser) for i in range(min(n, limit))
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
                site["landing_pad"] = landing(place, pad, base, code_end)
        else:
            raise InvalidLayout("Reserved compact scope kind")
        if emit:
            scopes.append(site)
        count += 1
        if count > 4096:
            raise InvalidLayout("Compact scope limit exceeded")
    raise InvalidLayout("Unterminated compact descriptor list")


def indexed_evidence(
    parser, addr, start, count, limit, offset, *, ranges, row_for, detail, start_for
):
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
                    row, _ = row_for(entry, hi)
                except InvalidLayout as exc:
                    row = dict(address=hex(entry), recognized=False, reason=str(exc))
                rows.append(row)
        return dict(unwind=rows, scanned=scanned, next_start=None)
    try:
        # Exact index addresses take precedence over a lookup by covered instruction.
        for lo, hi in ranges:
            if lo <= addr < hi:
                if (addr - lo) % 8:
                    raise InvalidLayout("Address is inside an unwind index record")
                return dict(
                    recognized=True, **detail(addr, hi, ranges, parser, offset, limit)
                )
        code = addr & ~1
        seg = ida_segment.getseg(code)
        if seg and seg.perm & ida_segment.SEGPERM_EXEC:
            for lo, hi in ranges:
                left, right = 0, (hi - lo) // 8
                while left < right:
                    mid = (left + right) // 2
                    if start_for(lo + 8 * mid) <= code:
                        left = mid + 1
                    else:
                        right = mid
                if left:
                    entry = lo + 8 * (left - 1)
                    if (
                        ida_segment.getseg(start_for(entry))
                        and seg.start_ea <= start_for(entry) < seg.end_ea
                    ):
                        return dict(
                            recognized=True,
                            **detail(entry, hi, ranges, parser, offset, limit),
                        )
        raise InvalidLayout("No unwind range for this address")
    except InvalidLayout as exc:
        return dict(address=hex(addr), recognized=False, reason=str(exc))
