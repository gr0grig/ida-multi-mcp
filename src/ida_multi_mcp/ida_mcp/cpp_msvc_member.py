"""Read stored Microsoft C++ method pointers paired with a validated ThrowInfo."""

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


def method_models(entry, width):
    if not entry["raw_name"].startswith(".P8") or "::*" not in entry["type_name"]:
        return ()
    if width == 4:
        models = {4: ("single",), 8: ("multiple",), 12: ("virtual",), 16: ("general",)}
    else:
        models = {8: ("single",), 16: ("multiple", "virtual"), 24: ("general",)}
    return models.get(entry["size_or_offset"], ())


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
        if read_bytes(td + parser.width * 2, 3) != b".P8":
            return None
        from .cpp_msvc_throw import detail

        entry = detail(parser, ea, 0, 1)["catchable_types"][0]
    except InvalidLayout:
        return None
    models = method_models(entry, parser.width)
    if not models:
        return None
    return dict(
        address=hex(ea),
        evidence="msvc_throw_info",
        abi="msvc",
        type_descriptor=entry["type_descriptor"],
        type_name=entry["type_name"],
        pointee_kind="function",
        size=entry["size_or_offset"],
        representation_candidates=list(models),
    )


def stored_method(parser, entry, ea):
    from .api_cpp import _code_target

    width = parser.width
    size = entry["size_or_offset"]
    layouts = method_models(entry, width)
    if not layouts:
        raise InvalidLayout(
            "Expected a Microsoft member-function pointer type and size"
        )
    data = read_bytes(ea, size)
    if not data or not all(ida_bytes.is_loaded(ea + i) for i in range(size)):
        raise InvalidLayout("Member-pointer storage contains unavailable bytes")
    result = dict(address=hex(ea), size=size, representation_candidates=list(layouts))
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
