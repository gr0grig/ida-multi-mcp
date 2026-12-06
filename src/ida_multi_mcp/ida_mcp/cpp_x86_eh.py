"""Decode 32-bit Microsoft FuncInfo records and compiler registration thunks."""

from itertools import islice
from struct import iter_unpack

import ida_funcs
import ida_segment
import ida_ua
import idautils

from .cpp_rtti import InvalidLayout, read_bytes, read_pointer, read_record
from .cpp_win_eh import frame_actions, frame_maps, validate_frame_maps


_VERSIONS = {0x19930520: 1, 0x19930521: 2, 0x19930522: 3}


def _version(word):
    return _VERSIONS.get(word & 0x1FFFFFFF)


def is_index_address(ea):
    return ea % 4 == 0 and bool(_version(read_pointer(ea, 4) or 0))


def _header(ea):
    magic, states, uw, tries, tb, ips, ip = read_record(ea, "7I", 28)
    version = _version(magic)
    if ea % 4 or version is None:
        raise InvalidLayout("Invalid Microsoft x86 FuncInfo signature")
    validate_frame_maps(0, states, uw, tries, tb, ips, ip)
    row = dict(
        address=hex(ea),
        evidence="msvc_x86_func_info",
        format_version=version,
        bbt_flags=magic >> 29,
        state_count=states,
        try_count=tries,
    )
    spec = 0
    if version >= 2:
        (spec,) = read_record(ea + 28, "I", 4)
        if spec:
            if not ida_segment.getseg(spec):
                raise InvalidLayout("Unmapped x86 exception specification")
            row["exception_specification"] = hex(spec)
    if version == 3:
        (row["eh_flags"],) = read_record(ea + 32, "I", 4)
    if not (states or tries or ips or spec):
        if not any(_thunk(x) for x in idautils.DataRefsTo(ea)):
            raise InvalidLayout("Empty FuncInfo without a registration thunk")
    return row, (states, uw, tries, tb, ips, ip)


def _code(ea):
    seg = ida_segment.getseg(ea)
    return seg and (
        seg.perm & ida_segment.SEGPERM_EXEC or seg.type == ida_segment.SEG_CODE
    )


def _thunk(ea):
    if not _code(ea):
        return None
    pos = ea
    # Current MSVC can prefix its registration handler with two hotpatch NOPs.
    if read_bytes(pos, 2) == b"\x90\x90":
        pos += 2
    if read_bytes(pos, 4) == b"\x8b\x54\x24\x08":
        # MSVC /GS wrappers inspect their establisher frame before the C++
        # dispatcher. Stay in the straight-line wrapper when looking for its tail.
        insn = ida_ua.insn_t()
        for _ in range(16):
            if read_bytes(pos, 1) == b"\xb8":
                break
            size = ida_ua.decode_insn(insn, pos)
            # A second /GS cookie can use an adjusted copy of the frame base.
            if size == 3 and read_bytes(pos, 2) == b"\x83\xc0":
                pos += size
                continue
            if size <= 0 or insn.get_canon_mnem() not in ("mov", "lea", "xor", "call"):
                return None
            pos += size
    raw = read_bytes(pos, 10)
    if not raw or raw[0] != 0xB8 or raw[5] != 0xE9:
        return None
    meta = int.from_bytes(raw[1:5], "little")
    destination = (
        pos + 10 + int.from_bytes(raw[6:], "little", signed=True)
    ) & 0xFFFFFFFF
    if not is_index_address(meta) or not _code(destination):
        return None
    return meta, dict(registration_handler=hex(ea), personality=hex(destination))


def _registration_store(reference):
    insn = ida_ua.insn_t()
    size = ida_ua.decode_insn(insn, reference)
    if size <= 0 or insn.get_canon_mnem() not in ("mov", "push"):
        return None
    pc = reference + size
    first = pc
    for _ in range(24):
        size = ida_ua.decode_insn(insn, pc)
        if size <= 0:
            return None
        raw = read_bytes(pc, size)
        if raw == b"\x64\xa3\0\0\0\0" or (
            raw
            and len(raw) == 7
            and raw[:2] == b"\x64\x89"
            and raw[2] & 0xC7 == 5
            and raw[3:] == bytes(4)
        ):
            return pc
        op = insn.get_canon_mnem()
        if op == "call" and pc == first and insn.ops[0].type == ida_ua.o_near:
            # One direct call into the MSVC EH prologue. Clang installs the
            # registration inline. Stop at unrelated calls and branches.
            pc = insn.ops[0].addr
            continue
        if op.startswith(("j", "ret")) or op == "call":
            return None
        pc += size
    return None


def _locate(addr):
    if is_index_address(addr):
        return addr, {}
    binding = _thunk(addr)
    if binding:
        return binding
    func = ida_funcs.get_func(addr)
    if func:
        # MSVC passes a handler to its EH prologue. Clang stores it in the local
        # registration frame. In both cases IDA exposes a direct code-to-data reference.
        for insn in islice(idautils.Heads(func.start_ea, func.end_ea), 40):
            for target in idautils.DataRefsFrom(insn):
                binding = _thunk(target)
                if binding:
                    store = _registration_store(insn)
                    if store is None:
                        continue
                    meta, fields = binding
                    return meta, dict(
                        function=hex(func.start_ea),
                        registration_reference=hex(insn),
                        registration_store=hex(store),
                        **fields,
                    )
    raise InvalidLayout(
        "No Microsoft x86 FuncInfo or registration thunk at this address"
    )


def unwind_action_targets(entry):
    """Return cleanup entry points from the function's verified x86 registration."""
    try:
        meta, binding = _locate(entry)
        if binding.get("function") != hex(entry):
            return set()
        _, (states, uw, *_) = _header(meta)
        return {int(row["target"], 16) for row in frame_actions(0, states, uw) if row["target"]}
    except InvalidLayout:
        return set()


def _page(start, count, limit):
    rows = []
    scanned = 0
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if seg.end_ea <= start or seg.type != ida_segment.SEG_DATA:
            continue
        pos = (max(start, seg.start_ea) + 3) & ~3
        while pos + 4 <= seg.end_ea:
            if scanned == count or len(rows) == limit:
                return dict(
                    unwind=rows, scanned=scanned, next_start="unwind:" + hex(pos)
                )
            n = min(count - scanned, (seg.end_ea - pos) // 4, 1024)
            data = read_bytes(pos, n * 4)
            if data is None:
                # A partially initialized chunk may still contain valid records.
                words = (read_pointer(a, 4) or 0 for a in range(pos, pos + n * 4, 4))
            else:
                words = (v for (v,) in iter_unpack("<I", data))
            for word in words:
                address = pos
                pos += 4
                scanned += 1
                if _version(word):
                    try:
                        row, _ = _header(address)
                        rows.append(row)
                    except InvalidLayout:
                        continue
                    if len(rows) == limit:
                        break
    return dict(unwind=rows, scanned=scanned, next_start=None)


def evidence(parser, addr, start, count, limit, offset):
    if addr is None:
        return _page(start, count, limit)
    try:
        meta, binding = _locate(addr)
        row, fields = _header(meta)
        handlers, actions, ips = frame_maps(parser, 0, *fields)
        row.update(recognized=True, **binding)
        for key, items in (
            ("handlers", handlers),
            ("unwind_actions", actions),
            ("ip_states", ips),
        ):
            row[key + "_count"] = len(items)
            row[key] = items[offset : offset + limit]
        row["next_offset"] = (
            offset + limit
            if max(len(handlers), len(actions), len(ips)) > offset + limit
            else None
        )
        return row
    except InvalidLayout as exc:
        return dict(address=hex(addr), recognized=False, reason=str(exc))
