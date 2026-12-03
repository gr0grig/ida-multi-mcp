"""Read stored Microsoft C++ member pointers paired with a validated ThrowInfo."""

import struct

import ida_segment
import ida_bytes
import ida_funcs

from .cpp_rtti import InvalidLayout, read_bytes, read_pointer


def _virtual_slot(target, width):
    """Recognize the complete receiver-vptr load, slot load and tail transfer."""
    function = ida_funcs.get_func(target)
    if not function or function.start_ea != target:
        return None
    data = read_bytes(target, min(32, function.end_ea - target))
    if not data:
        return None
    shadow = width == 8 and data.startswith(b"\x48\x83\xec\x28")
    if shadow:
        data = data[4:]
    rex = b"\x48" if width == 8 else b""
    if data.startswith(rex + b"\x8b\x01"):
        tail = data[len(rex) + 2 :]
        load, load_rm, jump_rm = rex + b"\x8b", 0x00, 0x20
        jumps = (b"\xff\xe0", rex + b"\xff\xe0")  # eax/rax
    elif width == 8 and data.startswith(b"\x4c\x8b\x11"):
        tail = data[3:]
        load, load_rm, jump_rm = b"\x4d\x8b", 0x12, None
        jumps = (b"\x49\xff\xe2",)  # r10
    else:
        return None
    # MSVC jumps through the slot directly. Clang loads a register and jumps to it.
    if jump_rm is not None and not shadow and tail.startswith(b"\xff"):
        opcode, operand, suffixes = b"\xff", jump_rm, (b"",)
    else:
        opcode, operand = load, load_rm
        restore = b"\x48\x83\xc4\x28" if shadow else b""
        suffixes = tuple(restore + jump for jump in jumps)
    if not tail.startswith(opcode) or len(tail) <= len(opcode):
        return None
    mode = tail[len(opcode)]
    if mode & 0x3F != operand or mode >= 0xC0:
        return None
    size = (0, 1, 4)[mode >> 6]
    start = len(opcode) + 1
    end = start + size
    if end > len(tail) or not tail[end:].startswith(suffixes):
        return None
    disp = int.from_bytes(tail[start:end], "little", signed=True)
    return disp // width if disp >= 0 and disp % width == 0 else None


def _data_kind(raw):
    # Q/R/S/T are the Microsoft member-storage qualifiers. E is __ptr64.
    return raw.startswith((".PQ", ".PR", ".PS", ".PT", ".PEQ", ".PER", ".PES", ".PET"))


def _member_models(entry, width):
    name = entry["raw_name"]
    if "::*" not in entry["type_name"]:
        return None, ()
    size = entry["size_or_offset"]
    if _data_kind(name):
        return "data", {
            4: ("single", "multiple"),
            8: ("virtual",),
            12: ("general",),
        }.get(size, ())
    if not name.startswith(".P8"):
        return None, ()
    if width == 4:
        models = {4: ("single",), 8: ("multiple",), 12: ("virtual",), 16: ("general",)}
    else:
        models = {8: ("single",), 16: ("multiple", "virtual"), 24: ("general",)}
    return "function", models.get(size, ())


def probe_throw(parser, ea):
    """Cheaply filter scan positions before validating the complete conversion list."""
    if ea % 4 or read_pointer(ea, 4) not in range(32):
        return None
    try:
        # MS ThrowInfo links are image-relative on x64, absolute on x86.
        ref = parser.msvc.ref
        array = ref(read_pointer(ea + 12, 4))
        count = read_pointer(array, 4)
        if not count or count > 1024:
            return None
        catchable = ref(read_pointer(array + 4, 4))
        td = ref(read_pointer(catchable + 4, 4))
        prefix = (read_bytes(td + parser.width * 2, 4) or b"").decode("latin1")
        if not prefix.startswith(".P8") and not _data_kind(prefix):
            return None
        from .cpp_msvc_throw import detail

        entry = detail(parser, ea, 0, 1)["catchable_types"][0]
    except InvalidLayout:
        return None
    kind, models = _member_models(entry, parser.width)
    if not models:
        return None
    return dict(
        address=hex(ea),
        evidence="msvc_throw_info",
        abi="msvc",
        type_descriptor=entry["type_descriptor"],
        type_name=entry["type_name"],
        pointee_kind=kind,
        size=entry["size_or_offset"],
        representation_candidates=list(models),
    )


def _loaded(ea, size):
    data = read_bytes(ea, size)
    if not data or not all(ida_bytes.is_loaded(ea + i) for i in range(size)):
        raise InvalidLayout("Member-pointer storage contains unavailable bytes")
    return data


def _compact_vbptr(parser, obj, entry):
    # A primary vftable can identify the exact complete owner. A derived
    # object's hierarchy, or several distinct vbptrs, cannot supply this offset.
    width = parser.width
    try:
        table = int.from_bytes(_loaded(obj, width), "little")
        if not table:
            return None
        owner, bases = parser.msvc.table(table)
    except InvalidLayout:
        return None
    raw = entry["raw_name"]
    owner_encoding = raw[4:] if raw.startswith(".PE") else raw[3:]
    if (
        owner["vfptr_offset"]
        or owner["construction_displacement_offset"]
        or not owner_encoding.startswith(owner["raw_name"][4:])
    ):
        return None
    offsets = {base["pdisp"] for base in bases if base["pdisp"] >= 0}
    return next(iter(offsets)) if len(offsets) == 1 else None


def _data_value(parser, entry, result, data, obj, null_ea):
    width = parser.width
    words = struct.unpack("<" + "i" * (len(data) // 4), data)
    offset = words[0]
    scalar = len(words) == 1
    null_pattern = offset in (0, -1) and (
        scalar or (words[-1] == -1 and not any(words[1:-1]))
    )
    if null_ea is not None:
        null = struct.unpack("<" + "i" * len(words), _loaded(null_ea, len(data)))
        if null[0] not in (0, -1) or (
            not scalar and (null[-1] != -1 or any(null[1:-1]))
        ):
            raise InvalidLayout(
                "The supplied same-type null has an unsupported encoding"
            )
        if null == words:
            return dict(result, kind="null_data_member")
    elif null_pattern:
        if scalar:
            return dict(
                result,
                kind="ambiguous_data_member",
                encoded_offset=offset,
                possible_kinds=["null_data_member", "data_member"],
            )
        return dict(result, kind="null_data_member")
    result.update(kind="data_member", member_offset=offset)
    if not scalar:
        vdisp = words[-1]
        if vdisp < 0 or vdisp % 4:
            raise InvalidLayout("Invalid Microsoft data-member vbtable offset")
        result["vbtable_offset"] = vdisp
        if len(words) == 3:
            result["vbptr_offset"] = words[1]
    if obj is None:
        return result
    base = obj
    if not ida_segment.getseg(base):
        raise InvalidLayout("Owner subobject is outside the mapped image")
    if len(words) == 2 or (len(words) == 3 and words[-1]):
        pdisp = words[1] if len(words) == 3 else _compact_vbptr(parser, obj, entry)
        if pdisp is None:
            result["unresolved_reason"] = (
                "No unique vbptr location from exact-owner class RTTI"
            )
            return result
        if len(words) == 2:
            result.update(vbptr_offset=pdisp, vbptr_evidence="complete_owner_rtti")
        vbptr = obj + pdisp
        table = int.from_bytes(_loaded(vbptr, width), "little")
        if not table:
            raise InvalidLayout("Missing owner vbtable")
        displacement = int.from_bytes(
            _loaded(table + words[-1], 4), "little", signed=True
        )
        base = vbptr + displacement
        result.update(vbtable=hex(table), virtual_base_displacement=displacement)
    address = base + offset
    if not 0 <= address < 1 << (width * 8) or not ida_segment.getseg(address):
        raise InvalidLayout("Data member falls outside the mapped image")
    return dict(result, member_address=hex(address))


def stored_value(parser, entry, ea, obj, null_ea):
    from .api_cpp import _code_target

    width = parser.width
    size = entry["size_or_offset"]
    kind, layouts = _member_models(entry, width)
    if not layouts:
        raise InvalidLayout("Expected a Microsoft member-pointer type and size")
    data = _loaded(ea, size)
    result = dict(address=hex(ea), size=size, representation_candidates=list(layouts))
    if kind == "data":
        return _data_value(parser, entry, result, data, obj, null_ea)
    if null_ea is not None or obj is not None:
        raise InvalidLayout(
            "member_null and object_addr apply to stored PE data-member pointers"
        )
    if not any(data[:width]):
        return dict(result, kind="null_member_function")
    target = _code_target(ea, width)
    if target is None:
        raise InvalidLayout("Stored member-function entry does not point to code")
    result.update(
        kind="member_function",
        entry=hex(target),
        this_adjustment=int.from_bytes(data[width : width + 4], "little", signed=True),
    )
    if layouts == ("general",):
        result["vbptr_offset"] = int.from_bytes(
            data[width + 4 : width + 8], "little", signed=True
        )
    if len(layouts) == 1 and layouts[0] in ("general", "virtual"):
        pos = width + (8 if layouts[0] == "general" else 4)
        result["vbtable_offset"] = int.from_bytes(
            data[pos : pos + 4], "little", signed=True
        )
    slot = _virtual_slot(target, width)
    if slot is not None:
        result.update(
            kind="virtual_member_function",
            slot_index=slot,
            slot_byte_offset=slot * width,
        )
    return result
