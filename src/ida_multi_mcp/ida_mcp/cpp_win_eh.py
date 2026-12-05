"""Read the AMD64 PE exception directory and Microsoft C++ FH3/FH4 metadata."""

import struct

import ida_funcs
import ida_idaapi
import ida_name
import ida_nalt
import ida_netnode
import ida_segment

from .cpp_rtti import InvalidLayout, read_bytes, read_record


def _directory():
    # The PE loader stores an SDK peheader_t in the IDB. Its data directories
    # start at byte 120, including for PE32+ (unlike the original file header).
    header = ida_netnode.netnode("$ PE header").valobj() or b""
    if (
        len(header) < 152
        or header[:6] != b"PE\0\0\x64\x86"
        or header[24:26] != b"\x0b\x02"
        or int.from_bytes(header[116:120], "little") < 4
    ):
        return None
    rva, size = struct.unpack_from("<II", header, 144)
    lo = ida_nalt.get_imagebase() + rva
    seg = ida_segment.getseg(lo)
    if not rva or not size or size % 12 or not seg or lo + size > seg.end_ea:
        return None
    return lo, lo + size


def is_index_address(ea):
    bounds = _directory()
    return bool(bounds and bounds[0] <= ea < bounds[1] and (ea - bounds[0]) % 12 == 0)


def _mapped(ea, code=False):
    seg = ida_segment.getseg(ea)
    if not seg or (
        code
        and not (
            seg.perm & ida_segment.SEGPERM_EXEC or seg.type == ida_segment.SEG_CODE
        )
    ):
        raise InvalidLayout(
            "Invalid PE code address" if code else "Unmapped PE metadata"
        )
    return ea


class _Reader:
    def __init__(self, ea):
        self.pos = _mapped(ea)
        self.end = ida_segment.getseg(ea).end_ea

    def take(self, n):
        if self.pos + n > self.end:
            raise InvalidLayout("Truncated PE exception record")
        data = read_bytes(self.pos, n)
        if data is None:
            raise InvalidLayout("Missing PE exception bytes")
        self.pos += n
        return int.from_bytes(data, "little")

    def packed(self):
        first = self.take(1)
        if first & 15 == 15:
            return self.take(4)
        width = 1
        while first & (1 << (width - 1)):
            width += 1
        word = first | (self.take(width - 1) << 8) if width > 1 else first
        return word >> width


def _count(n):
    if n > 4096:
        raise InvalidLayout("PE exception map exceeds 4096 entries")
    return n


def _handler_version(ea):
    names = [ida_name.get_ea_name(ea)]
    func = ida_funcs.get_func(ea)
    if func and func.start_ea == ea and func.flags & ida_funcs.FUNC_THUNK:
        dest = ida_funcs.calc_thunk_func_target(func)
        if isinstance(dest, tuple):
            dest = dest[0]
        if dest not in (None, ida_idaapi.BADADDR):
            names.append(ida_name.get_ea_name(dest))
    for name in names:
        key = name.lstrip(".").removeprefix("j_").removeprefix("__imp_").lstrip("_")
        if key in ("CxxFrameHandler3", "GSHandlerCheck_EH"):
            return 3, name
        if key in ("CxxFrameHandler4", "GSHandlerCheck_EH4"):
            return 4, name
    return None, names[0]


def _runtime(entry, base):
    begin, end, unwind = read_record(entry, "III", 12)
    if not (0 < begin < end and unwind):
        raise InvalidLayout("Invalid PE runtime function range")
    _mapped(base + begin, True)
    _mapped(base + end - 1, True)
    return base + begin, base + end, unwind


def _row(entry, base):
    start, end, unwind = _runtime(entry, base)
    row = dict(
        evidence="pe_x64_unwind",
        address=hex(entry),
        range_start=hex(start),
        range_end=hex(end),
    )
    seen = set()
    while len(seen) < 32 and unwind not in seen:
        seen.add(unwind)
        if unwind & 1:
            if unwind & 2:
                raise InvalidLayout("Misaligned indirect runtime function")
            start, _, unwind = _runtime(base + (unwind & ~1), base)
            continue
        if unwind % 4:
            raise InvalidLayout("Misaligned PE unwind info")
        info = base + unwind
        version_flags, prolog, slots, frame = read_record(info, "4B", 4)
        version, flags = version_flags & 7, version_flags >> 3
        row.update(unwind_info=hex(info), unwind_version=version)
        if version not in (1, 2):
            row["model"] = "unsupported_unwind_version"
            return row, None
        if flags & ~7 or flags & 4 and flags & 3:
            raise InvalidLayout("Invalid PE unwind flags")
        tail = info + 4 + ((slots + 1) // 2) * 4
        if slots and read_bytes(info + 4, slots * 2) is None:
            raise InvalidLayout("Truncated PE unwind codes")
        if flags & 4:
            start, _, unwind = _runtime(tail, base)
            continue
        row.update(
            prolog_size=prolog,
            unwind_slots=slots,
            frame_register=frame & 15,
            frame_offset=(frame >> 4) * 16,
        )
        if len(seen) > 1:
            row["primary_range_start"] = hex(start)
        if not flags & 3:
            row["model"] = "unwind_only"
            return row, None
        (handler_rva,) = read_record(tail, "I", 4)
        if not handler_rva:
            raise InvalidLayout("Null PE exception handler")
        handler = _mapped(base + handler_rva, True)
        fh, name = _handler_version(handler)
        row.update(
            model="language_handler",
            personality=hex(handler),
            personality_name=name,
            handler_data=hex(tail + 4),
        )
        payload = read_bytes(tail + 4, 4)
        if payload is None and fh is None:
            return row, None
        metadata_rva = int.from_bytes(payload or b"", "little")
        if not metadata_rva:
            if fh:
                raise InvalidLayout("Null C++ FuncInfo RVA")
            return row, None
        metadata = base + metadata_rva
        if fh is None:
            # FH3 can be identified in statically linked images without handler symbols.
            magic = read_bytes(metadata, 4)
            if not magic or int.from_bytes(magic, "little") & 0x1FFFFFFF != 0x19930522:
                return row, None
            fh = 3
            row["format_evidence"] = "func_info_magic"
        else:
            row["format_evidence"] = "handler_symbol"
        row.update(model=f"msvc_fh{fh}", func_info=hex(_mapped(metadata)))
        return row, (fh, metadata, start)
    raise InvalidLayout("Cyclic or overlong PE unwind chain")


def _catch(parser, base, td, adjectives, target, obj):
    r = dict(
        kind="catch" if td else "catch_all",
        target=hex(_mapped(base + target, True)),
        adjectives=adjectives,
        by_reference=bool(adjectives & 8),
        catch_object_offset=obj,
    )
    if td:
        r.update(parser.msvc.exception_type(_mapped(base + td)))
    return r


def _fh3_header(base, ea):
    fields = read_record(ea, "7IiII", 40)
    magic, states, uw, tries, tb, ips, ip, *_ = fields
    if magic & 0x1FFFFFFF != 0x19930522:
        raise InvalidLayout("Unsupported FH3 FuncInfo magic")
    validate_frame_maps(base, states, uw, tries, tb, ips, ip)
    return fields


def validate_frame_maps(base, states, uw, tries, tb, ips, ip):
    for n, rva, stride in ((states, uw, 8), (tries, tb, 20), (ips, ip, 8)):
        if _count(n):
            if not rva:
                raise InvalidLayout("Missing FH3 map")
            segment = ida_segment.getseg(base + rva)
            if not segment or base + rva + stride * n > segment.end_ea:
                raise InvalidLayout("Truncated FH3 map")


def _fh3(parser, base, ea):
    magic, states, uw, tries, tb, ips, ip, help_offset, es, flags = _fh3_header(
        base, ea
    )
    result = dict(bbt_flags=magic >> 29, eh_flags=flags, unwind_help_offset=help_offset)
    if es:
        result["exception_specification"] = hex(_mapped(base + es))
    return result, *frame_maps(parser, base, states, uw, tries, tb, ips, ip)


def frame_actions(base, states, uw):
    actions = []
    for i in range(states):
        parent, target = read_record(base + uw + 8 * i, "iI", 8)
        if not -1 <= parent < i:
            raise InvalidLayout("Invalid FH3 unwind state")
        actions.append(
            dict(
                state=i,
                to_state=parent,
                kind="funclet" if target else "none",
                target=hex(_mapped(base + target, True)) if target else None,
            )
        )
    return actions


def frame_maps(parser, base, states, uw, tries, tb, ips, ip):
    actions = frame_actions(base, states, uw)
    handlers, ip_states = [], []
    for i in range(tries):
        low, high, last, n, array = read_record(base + tb + 20 * i, "iiiII", 20)
        if (
            not (0 <= low <= high <= last)
            or not array
            or not n
            or len(handlers) + n > 4096
        ):
            raise InvalidLayout("Invalid FH3 try block")
        for j in range(n):
            if parser.width == 8:
                adj, td, obj, target, frame = read_record(
                    base + array + 20 * j, "IIiIi", 20
                )
                extra = dict(frame_offset=frame)
            else:
                adj, td, obj, target = read_record(array + 16 * j, "IIiI", 16)
                extra = {}
            handlers.append(
                dict(
                    try_index=i,
                    index=j,
                    try_low=low,
                    try_high=high,
                    catch_high=last,
                    **extra,
                    **_catch(parser, base, td, adj, target, obj),
                )
            )
    for i in range(ips):
        addr, state = read_record(base + ip + 8 * i, "Ii", 8)
        ip_states.append(dict(address=hex(_mapped(base + addr, True)), state=state))
    return handlers, actions, ip_states


def _fh4(parser, base, ea, start):
    r = _Reader(ea)
    flags = r.take(1)
    if flags & 128:
        raise InvalidLayout("Reserved FH4 FuncInfo bit")
    result = dict(
        is_catch=bool(flags & 1),
        separated=bool(flags & 2),
        synchronous=bool(flags & 32),
        noexcept=bool(flags & 64),
    )
    if flags & 4:
        result["bbt_flags"] = r.packed()
    uw = r.take(4) if flags & 8 else 0
    tb = r.take(4) if flags & 16 else 0
    ip = r.take(4)
    if flags & 1:
        result["frame_offset"] = r.packed()
    actions, handlers, ip_states = [], [], []
    if uw:
        r = _Reader(base + uw)
        n = _count(r.packed())
        first = r.pos
        offsets = {}
        for i in range(n):
            pos = r.pos
            encoded = r.packed()
            kind, distance = encoded & 3, encoded >> 2
            previous = pos - distance
            if previous >= first and previous not in offsets:
                raise InvalidLayout("Invalid FH4 unwind state displacement")
            row = dict(
                state=i,
                to_state=offsets.get(previous, -1),
                kind=("none", "destructor_object", "destructor_pointer", "funclet")[
                    kind
                ],
            )
            offsets[pos] = i
            if kind:
                row["target"] = hex(_mapped(base + r.take(4), True))
            if kind in (1, 2):
                row["object_offset"] = r.packed()
            actions.append(row)
    if tb:
        r = _Reader(base + tb)
        for i in range(_count(r.packed())):
            low, high, last = (r.packed() for _ in range(3))
            if not low <= high <= last:
                raise InvalidLayout("Invalid FH4 try states")
            hr = _Reader(base + r.take(4))
            n = hr.packed()
            if not n or len(handlers) + n > 4096:
                raise InvalidLayout("Invalid FH4 handler count")
            for j in range(n):
                bits = hr.take(1)
                count = (bits >> 4) & 3
                if bits & 0xC0 or count == 3:
                    raise InvalidLayout("Reserved FH4 handler bits")
                adj = hr.packed() if bits & 1 else 0
                td = hr.take(4) if bits & 2 else 0
                obj = hr.packed() if bits & 4 else 0
                target = hr.take(4)
                cont = [
                    hex(
                        _mapped(
                            base + hr.take(4) if bits & 8 else start + hr.packed(), True
                        )
                    )
                    for _ in range(count)
                ]
                handlers.append(
                    dict(
                        try_index=i,
                        index=j,
                        try_low=low,
                        try_high=high,
                        catch_high=last,
                        continuations=cont,
                        **_catch(parser, base, td, adj, target, obj),
                    )
                )
    if ip and flags & 2:
        r = _Reader(base + ip)
        ip = 0
        for _ in range(_count(r.packed())):
            entry, table = r.take(4), r.take(4)
            if base + entry == start:
                ip = table
    if ip:
        r = _Reader(base + ip)
        pc = start
        for _ in range(_count(r.packed())):
            pc += r.packed()
            ip_states.append(dict(address=hex(_mapped(pc, True)), state=r.packed() - 1))
    return result, handlers, actions, ip_states


def evidence(parser, addr, start, count, limit, offset):
    bounds = _directory()
    base = ida_nalt.get_imagebase()
    if addr is None:
        rows = []
        if bounds:
            lo, hi = bounds
            entry = lo + max(0, (start - lo + 11) // 12) * 12
            while entry < hi and len(rows) < min(limit, count):
                try:
                    row, metadata = _row(entry, base)
                    if row.get("format_evidence") == "func_info_magic":
                        _fh3_header(base, metadata[1])
                except InvalidLayout as exc:
                    row = dict(address=hex(entry), recognized=False, reason=str(exc))
                rows.append(row)
                entry += 12
            if entry < hi:
                return dict(
                    unwind=rows, scanned=len(rows), next_start="unwind:" + hex(entry)
                )
        return dict(unwind=rows, scanned=len(rows), next_start=None)
    try:
        if not bounds:
            raise InvalidLayout("PE exception directory is unavailable")
        lo, hi = bounds
        if lo <= addr < hi:
            if (addr - lo) % 12:
                raise InvalidLayout("Address is inside a PE runtime function entry")
            entry = addr
        else:
            left, right = 0, (hi - lo) // 12
            while left < right:
                mid = (left + right) // 2
                (begin,) = read_record(lo + 12 * mid, "I", 4)
                if base + begin <= addr:
                    left = mid + 1
                else:
                    right = mid
            if not left:
                raise InvalidLayout("No PE unwind entry covers this address")
            entry = lo + 12 * (left - 1)
            begin, end, _ = _runtime(entry, base)
            if not begin <= addr < end:
                raise InvalidLayout("No PE unwind entry covers this address")
        row, metadata = _row(entry, base)
        row.update(recognized=True, next_offset=None)
        if metadata:
            fh, ea, fn = metadata
            try:
                fields, handlers, actions, ips = (
                    _fh3(parser, base, ea) if fh == 3 else _fh4(parser, base, ea, fn)
                )
                row.update(fields)
                for key, items in (
                    ("handlers", handlers),
                    ("unwind_actions", actions),
                    ("ip_states", ips),
                ):
                    row[key + "_count"] = len(items)
                    row[key] = items[offset : offset + limit]
                if max(len(handlers), len(actions), len(ips)) > offset + limit:
                    row["next_offset"] = offset + limit
            except InvalidLayout as exc:
                row["metadata_error"] = str(exc)
                if row.get("format_evidence") == "func_info_magic":
                    row["recognized"] = False
        return row
    except InvalidLayout as exc:
        return dict(address=hex(addr), recognized=False, reason=str(exc))
