"""Read the native Microsoft ThrowInfo and catchable conversion records."""

import ida_segment
import idautils

from .cpp_rtti import InvalidLayout, read_record


def _function(parser, key, value):
    if not value:
        return {key: None}
    address = parser.msvc.ref(value)
    if parser.opd:
        descriptor = parser.opd.resolve(address)
        if not descriptor:
            raise InvalidLayout("Invalid Microsoft exception function descriptor")
        return {key: hex(descriptor[0]), key + "_descriptor": hex(address)}
    seg = ida_segment.getseg(address)
    if not seg or not (
        seg.perm & ida_segment.SEGPERM_EXEC or seg.type == ida_segment.SEG_CODE
    ):
        raise InvalidLayout("Invalid Microsoft exception function pointer")
    return {key: hex(address)}


def detail(parser, ea, offset, limit):
    if ea % 4:
        raise InvalidLayout("Unaligned Microsoft ThrowInfo")
    flags, destroy, forward, table = read_record(ea, "4I", 16)
    if flags & ~31 or not table:
        raise InvalidLayout("Invalid Microsoft ThrowInfo header")
    table = parser.msvc.ref(table)
    (count,) = read_record(table, "I", 4)
    if not 1 <= count <= 1024:
        raise InvalidLayout("Invalid catchable type count")
    entries = read_record(table + 4, f"{count}I", count * 4)
    types = []
    first = None
    for i, pointer in enumerate(entries):
        address = parser.msvc.ref(pointer)
        props, td, mdisp, pdisp, vdisp, size, copy = read_record(address, "IIiiiiI", 28)
        if (
            props & ~31
            or size <= 0
            or pdisp < -1
            or (pdisp >= 0 and (vdisp < 0 or vdisp % 4))
        ):
            raise InvalidLayout("Invalid Microsoft catchable conversion")
        ty = parser.msvc.exception_type(parser.msvc.ref(td))
        copy_fn = _function(parser, "copy_function", copy)
        if i == 0:
            first = ty
        if offset <= i < offset + limit:
            types.append(
                dict(
                    index=i,
                    address=hex(address),
                    properties=props,
                    mdisp=mdisp,
                    pdisp=pdisp,
                    vdisp=vdisp,
                    size_or_offset=size,
                    **copy_fn,
                    **ty,
                )
            )
    return dict(
        address=hex(ea),
        evidence="msvc_throw_info",
        attributes=flags,
        thrown_type=first,
        **_function(parser, "destructor", destroy),
        **_function(parser, "forward_compatibility", forward),
        catchable_array=hex(table),
        catchable_count=count,
        catchable_types=types,
        next_offset=offset + limit if count > offset + limit else None,
    )


def references(parser, function):
    """Report code references to complete, validated records in a throwing function."""
    seen = set()
    for insn in idautils.FuncItems(function):
        for target in idautils.DataRefsFrom(insn):
            if target in seen:
                continue
            seen.add(target)
            try:
                meta = detail(parser, target, 0, 1)
            except InvalidLayout:
                continue
            yield dict(
                kind="throw_info_reference",
                ea=hex(insn),
                throw_info=hex(target),
                catchable_count=meta["catchable_count"],
                **meta["thrown_type"],
            )
