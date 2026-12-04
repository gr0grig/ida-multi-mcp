"""Itanium pointer-to-member descriptors and stored values in linked ELF and x86 PE images."""

import ida_bytes
import ida_funcs
import ida_ida
import ida_segment

from .cpp_rtti import InvalidLayout, read_pointer, read_record, signed_word


_SCALARS = frozenset("bcahstijlmxynofdegw") | {"Du", "Ds", "Di", "Dn"}


def member_type(reader, ea, header):
    width = reader.width
    name, raw, kind = header
    if kind != "pointer_to_member":
        raise InvalidLayout("Expected pointer-to-member RTTI")
    owner = read_pointer(ea + 4 * width, width)
    pointee = read_pointer(ea + 3 * width, width)
    if not owner or not pointee:
        raise InvalidLayout("Missing owner or pointee type descriptor")
    owner_type = reader.exception_type(owner)
    member = reader.exception_type(pointee)
    if owner_type.get("type_kind") not in ("class", "si", "vmi"):
        raise InvalidLayout("Unresolved member-pointer owner class")
    if not raw.startswith("M" + owner_type["raw_name"]):
        raise InvalidLayout("Member-pointer type encoding disagrees with its owner")
    member_kind = member.get("type_kind")
    if member_kind is None:
        # A dynamically linked fundamental type may only have its imported RTTI name.
        if (
            member.get("type_evidence") != "symbol"
            or member.get("raw_name") not in _SCALARS
        ):
            raise InvalidLayout("Unresolved member-pointer pointee type")
        member_kind = "fundamental"
    encoded = raw[1 + len(owner_type["raw_name"]) :].lstrip("rVK")
    if (member_kind == "fundamental" or encoded in _SCALARS) and encoded != member[
        "raw_name"
    ]:
        raise InvalidLayout(
            "Member-pointer type encoding disagrees with the fundamental pointee"
        )
    if encoded.startswith("F") and member_kind != "function":
        raise InvalidLayout("Member-pointer type encoding requires a function pointee")
    return dict(
        type_name=name,
        raw_name=raw,
        type_kind=kind,
        qualifier_flags=read_record(ea + 2 * width, "I", 4)[0],
        owner_type_descriptor=hex(owner),
        owner_type=owner_type["type_name"],
        pointee=hex(pointee),
        pointee_type=member["type_name"],
        pointee_kind=member_kind,
    )


def describe(parser, ea):
    if parser.tendra and read_pointer(ea, 4) == 8:
        from .api_cpp import _code_target

        return parser.tendra.member_type(ea, _code_target)
    reader = parser.itanium
    try:
        return member_type(reader, ea, reader.type_header(ea))
    except InvalidLayout as ordinary:
        if not parser.relative:
            raise
        # The two candidate runtime vtable symbols can be adjacent imports.
        # Validate the owner and pointee under the same ABI as the descriptor.
        reader = parser.relative
        try:
            return member_type(reader, ea, reader.type_header(ea))
        except InvalidLayout:
            raise ordinary


def probe(parser, ea):
    if parser.tendra and read_pointer(ea, 4) == 8:
        try:
            return describe(parser, ea)
        except InvalidLayout:
            return None
    pointer = read_pointer(ea + parser.width, parser.width)
    if not pointer:
        return None
    initial = read_pointer(pointer, 1)
    if initial != ord("M") and not (
        initial == ord("*") and read_pointer(pointer + 1, 1) == ord("M")
    ):
        return None
    try:
        return describe(parser, ea)
    except InvalidLayout:
        return None


def stored_value(parser, info, ea, obj):
    from .api_cpp import _code_target, _identify, _details

    width = parser.width
    if not (
        ida_ida.inf_get_filetype() == ida_ida.f_ELF
        or ida_ida.inf_get_filetype() == ida_ida.f_PE
        and ida_ida.inf_get_procname().lower() == "metapc"
    ):
        raise InvalidLayout("Stored Itanium member pointers require ELF or x86/x64 PE")
    size = 2 * width if info["pointee_kind"] == "function" else width
    if not all(ida_bytes.is_loaded(ea + i) for i in range(size)):
        raise InvalidLayout("Member-pointer storage contains uninitialized bytes")
    ptr = read_pointer(ea, width)
    if ptr is None:
        raise InvalidLayout("Member-pointer storage is unavailable")
    value = dict(address=hex(ea), evidence="member_pointer_value")
    if info["pointee_kind"] != "function":
        displacement = signed_word(ptr, width) - (
            1 if info.get("abi") == "tendra" else 0
        )
        if displacement == -1:
            return dict(value, kind="null_data_member")
        value.update(kind="data_member", member_offset=displacement)
        if obj is not None:
            address = obj + displacement
            if not (0 <= address < 1 << (8 * width)) or not ida_segment.getseg(address):
                raise InvalidLayout("Data member falls outside the mapped object image")
            value["member_address"] = hex(address)
        return value

    if info.get("abi") == "tendra":
        return parser.tendra.stored_method(info, ea, obj, value)

    proc = ida_ida.inf_get_procname().lower()
    if (
        proc
        not in (
            "metapc",
            "arm",
            "ppc",
            "ppcl",
            "mipsb",
            "mipsl",
            "riscv",
            "hppa",
            "sh3",
            "sh4",
            "sh3b",
            "sh4b",
        )
        and not parser.m68k
    ):
        raise InvalidLayout(
            "Unsupported member-function pointer encoding for this processor"
        )
    adj = read_pointer(ea + width, width)
    if adj is None:
        raise InvalidLayout("Truncated member-function pointer")
    tag_in_adjustment = proc in ("arm", "mipsb", "mipsl")
    virtual = (adj if tag_in_adjustment else ptr) & 1
    value["virtual_tag_word"] = "adjustment" if tag_in_adjustment else "pointer"
    if not ptr and not virtual:
        return dict(value, kind="null_member_function")
    adjustment = signed_word(adj, width) >> int(tag_in_adjustment)
    value["this_adjustment"] = adjustment
    if not virtual:
        target = _code_target(ea, width, opd=parser.opd)
        if target is None:
            raise InvalidLayout(
                "Direct member-function pointer does not resolve to code"
            )
        func = ida_funcs.get_func(target)
        if func and func.start_ea != target:
            raise InvalidLayout(
                "Direct member-function pointer falls inside a function"
            )
        value.update(kind="direct_member_function", target=hex(target))
        if parser.opd and parser.opd.resolve(ptr):
            value["function_descriptor"] = hex(ptr - 2 if proc == "hppa" else ptr)
            if proc == "hppa":
                value["raw_target"] = hex(ptr)
        if proc == "arm" and width == 4:
            value["instruction_set"] = "thumb" if ptr & 1 else "arm"
        return value

    displacement = signed_word(ptr, width) - (0 if tag_in_adjustment else 1)
    if displacement < 0 or displacement % 4:
        raise InvalidLayout("Invalid virtual member-function slot displacement")
    value.update(kind="virtual_member_function", slot_offset=displacement)
    if obj is None:
        return value
    receiver = obj + adjustment
    if not 0 <= receiver < 1 << (8 * width):
        raise InvalidLayout("Adjusted receiver exceeds the address space")
    table = read_pointer(receiver, width)
    if not table:
        raise InvalidLayout("Missing vptr at the adjusted receiver")
    found, reason = _identify(parser, table, False)
    if not found or found[0]["evidence"] != "itanium_rtti":
        raise InvalidLayout(reason or "Missing Itanium vtable at the adjusted receiver")
    header, bases = found
    if not any(
        base.get("type_descriptor") == info["owner_type_descriptor"] for base in bases
    ):
        raise InvalidLayout(
            "Receiver hierarchy does not contain the member-pointer owner"
        )
    stride = header.get("slot_stride", width)
    index, remainder = divmod(displacement, stride)
    if remainder or index > 65536:
        raise InvalidLayout(
            "Virtual displacement falls outside the supported slot range"
        )
    row = _details(table, parser, header, bases, index, 1, None)
    if not row["slots"] or row["slots"][0].get("target") is None:
        raise InvalidLayout(
            "Virtual displacement does not select a method in this table"
        )
    slot = row["slots"][0]
    value.update(
        adjusted_receiver=hex(receiver),
        vtable=hex(table),
        slot_index=index,
        slot_address=slot["ea"],
        target=slot["target"],
    )
    return value
