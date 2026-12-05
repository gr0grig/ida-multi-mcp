"""Memory reading and writing operations for ida-multi-mcp.

This module provides batch operations for reading and writing memory at various
granularities (bytes, integers, strings) and patching binary data.
"""

import re
import codecs

from typing import Annotated
import ida_bytes
import ida_ida
import ida_nalt
import ida_typeinf
import idaapi

from .rpc import tool
from .sync import idasync
from .utils import (
    IntRead,
    IntWrite,
    MemoryPatch,
    MemoryRead,
    enclosing_named_aggregate,
    normalize_list_input,
    parse_address,
    read_bytes_bss_safe,
    read_int_bss_safe,
)


# ============================================================================
# Memory Reading Operations
# ============================================================================


_MAX_READ_SIZE = 1048576  # 1MB max read per region
_MAX_BATCH_SIZE = 500     # Max items in a single batch request


@tool
@idasync
def get_bytes(regions: list[MemoryRead] | MemoryRead) -> list[dict]:
    """Read raw bytes at one or more addresses.

    Reads the static IDB image. Unloaded bytes in data, BSS and common segments read as zero. Missing bytes elsewhere return an error with the first unavailable address."""
    if isinstance(regions, dict):
        regions = [regions]

    # Security: limit batch size
    if len(regions) > _MAX_BATCH_SIZE:
        from .sync import IDAError
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} regions per request")

    results = []
    for item in regions:
        addr = item.get("addr", "")
        size = item.get("size", 0)

        try:
            # Security: enforce max read size to prevent memory exhaustion
            if size < 0 or size > _MAX_READ_SIZE:
                raise ValueError(f"Size must be between 0 and {_MAX_READ_SIZE} (got {size})")
            ea = parse_address(addr)
            data = " ".join(f"{x:#02x}" for x in read_bytes_bss_safe(ea, size))
            results.append({"addr": addr, "data": data})
        except Exception as e:
            results.append({"addr": addr, "data": None, "error": str(e)})

    return results


_INT_CLASS_RE = re.compile(r"^(?P<sign>[iu])(?P<bits>8|16|32|64)(?P<endian>le|be)?$")


def _parse_int_class(text: str) -> tuple[int, bool, str, str]:
    if not text:
        raise ValueError("Missing integer class")

    cleaned = text.strip().lower()
    match = _INT_CLASS_RE.match(cleaned)
    if not match:
        raise ValueError(f"Invalid integer class: {text}")

    bits = int(match.group("bits"))
    signed = match.group("sign") == "i"
    endian = match.group("endian") or "le"
    byte_order = "little" if endian == "le" else "big"
    normalized = f"{'i' if signed else 'u'}{bits}{endian}"
    return bits, signed, byte_order, normalized


def _parse_int_value(text: str, signed: bool, bits: int) -> int:
    if text is None:
        raise ValueError("Missing integer value")

    value_text = str(text).strip()
    try:
        value = int(value_text, 0)
    except ValueError:
        raise ValueError(f"Invalid integer value: {text}")

    if not signed and value < 0:
        raise ValueError(f"Negative value not allowed for u{bits}")

    return value


@tool
@idasync
def get_int(
    queries: Annotated[
        list[IntRead] | IntRead,
        "Integer read requests (ty, addr). ty: i8/u64/i16le/i16be/etc",
    ],
) -> list[dict]:
    """Read integer values from the static IDB. Unavailable bytes outside data, BSS and common segments produce an error."""
    if isinstance(queries, dict):
        queries = [queries]

    # Security: limit batch size
    if len(queries) > _MAX_BATCH_SIZE:
        from .sync import IDAError
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} queries per request")

    results = []
    for item in queries:
        addr = item.get("addr", "")
        ty = item.get("ty", "")

        try:
            bits, signed, byte_order, normalized = _parse_int_class(ty)
            ea = parse_address(addr)
            size = bits // 8
            data = read_bytes_bss_safe(ea, size)
            if len(data) != size:
                raise ValueError(f"Failed to read {size} bytes at {addr}")

            value = int.from_bytes(data, byte_order, signed=signed)
            results.append(
                {"addr": addr, "ty": normalized, "value": value, "error": None}
            )
        except Exception as e:
            results.append(
                {"addr": addr, "ty": ty, "value": None, "error": str(e)}
            )

    return results


def _read_terminated_text(ea, limit, codec, width):
    segment = idaapi.getseg(ea)
    if segment is None:
        raise ValueError("Address is not mapped in the IDB")
    limit = min(limit, segment.end_ea - ea)
    data = bytearray()
    terminator = bytes(width)
    for offset in range(0, limit, 4096):
        size = min(4096, limit - offset)
        chunk = read_bytes_bss_safe(ea + offset, size, stop_at_unavailable=True)
        for pos in range(0, len(chunk) - width + 1, width):
            if chunk[pos:pos + width] == terminator:
                data.extend(chunk[:pos])
                return data.decode(codec)
        data.extend(chunk)
        if len(chunk) != size:
            break
    raise ValueError("NUL terminator not found within the read bounds")


@tool
@idasync
def get_string(
    addrs: Annotated[list[str] | str, "Addresses to read strings from"],
    encoding: Annotated[str, "Optional explicit text encoding (e.g. utf-8, cp1251, utf-16le); reads raw NUL-terminated data"] = "",
    max_length: Annotated[int, "Maximum bytes to read when encoding is specified (default 4096, max 65536)"] = 4096,
) -> list[dict]:
    """Read NUL-terminated strings at one or more addresses.

    Use when you have a pointer from decompiler output; to search for a string
    by content use find(type="string") instead. Explicit encoding also works
    for character arrays that IDA has not defined as string literals. Automatic reads use the defined IDA string type and recognize empty C strings and empty char arrays. Wide character arrays use the IDB byte order and require a terminator within the array."""
    addrs = normalize_list_input(addrs)
    results = []

    for addr in addrs:
        try:
            ea = parse_address(addr)
            if encoding:
                if not 1 <= max_length <= 65536:
                    raise ValueError("max_length must be between 1 and 65536 bytes")
                codec = codecs.lookup(encoding).name
                width = 4 if codec.startswith('utf-32') else 2 if codec.startswith('utf-16') else 1
                results.append({"addr": addr, "value": _read_terminated_text(ea, max_length, codec, width)})
                continue
            defined = ida_bytes.is_strlit(ida_bytes.get_flags(ea))
            tif = ida_typeinf.tinfo_t()
            array = not defined and ida_nalt.get_tinfo(tif, ea) and tif.is_array()
            if array:
                element = tif.get_array_element()
                width = element.get_size()
                if (element.is_integral() and width in (2, 4)
                        and {element.get_type_name(), element.get_final_type_name()}
                        & {"wchar_t", "WCHAR", "char16_t", "char32_t"}):
                    codec = f"utf-{width * 8}-{'be' if ida_ida.inf_is_be() else 'le'}"
                    results.append({"addr": addr, "value": _read_terminated_text(ea, tif.get_size(), codec, width)})
                    continue
            strtype = ida_nalt.get_str_type(ea) if defined else ida_nalt.STRTYPE_C
            raw = idaapi.get_strlit_contents(ea, -1, strtype)
            if not raw:
                char_array = array and tif.get_array_element().is_decl_char()
                c_string = ida_nalt.get_str_type_code(strtype) in (
                    ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16, ida_nalt.STRTYPE_C_32)
                if (defined and c_string) or char_array:
                    width = ida_nalt.get_strtype_bpu(strtype)
                    if width > 0 and read_bytes_bss_safe(ea, width) == bytes(width):
                        results.append({"addr": addr, "value": ""})
                        continue
                results.append({"addr": addr, "value": None, "error": "No string at address"})
                continue
            value = raw.decode("utf-8", errors="replace")
            results.append({"addr": addr, "value": value})
        except Exception as e:
            results.append({"addr": addr, "value": None, "error": str(e)})

    return results


def _interior_object_type(ea):
    head = ida_bytes.get_item_head(ea)
    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, head):
        return _type_at_offset(tif, ea - head) if ea != head else None
    if not ida_bytes.is_data(ida_bytes.get_flags(head)):
        return None
    aggregate = enclosing_named_aggregate(head)
    if aggregate is None:
        return None
    base, owner = aggregate
    field = _type_at_offset(owner, ea - base)
    if field is None:
        raise ValueError(f"Address {ea:#x} is inside the aggregate at {base:#x} without a distinct "
                         "typed field or array element here. Use get_int or get_bytes for a raw read.")
    return field


def _type_at_offset(tif, offset):
    while offset:
        if offset >= tif.get_size():
            return None
        if tif.is_array():
            element = tif.get_array_element()
            size = element.get_size()
            if not 0 < size < ida_typeinf.BADSIZE:
                return None
            offset %= size
            tif = element
        elif tif.is_struct():
            fields = ida_typeinf.udt_type_data_t()
            if not tif.get_udt_details(fields):
                return None
            matches = [m for m in fields if m.offset <= offset * 8 < m.offset + m.size]
            if len(matches) != 1:
                return None
            field = matches[0]
            if field.offset % 8 or field.type.is_bitfield() or field.size != field.type.get_size() * 8:
                return None
            offset -= field.offset // 8
            tif = ida_typeinf.tinfo_t(field.type)
        else:
            return None
    return tif


def get_global_variable_value_internal(ea: int) -> str:
    import ida_funcs
    from .sync import IDAError

    func = ida_funcs.get_func(ea)
    if func and func.start_ea == ea:
        raise IDAError(f"Function at {ea:#x} has no global variable value")
    tif = _interior_object_type(ea)
    has_type = tif is not None
    if not has_type:
        tif = ida_typeinf.tinfo_t()
        has_type = ida_nalt.get_tinfo(tif, ea)
        head = ida_bytes.get_item_head(ea)
        if ea != head and not (has_type and idaapi.get_name(ea)):
            raise IDAError(f"Address {ea:#x} is inside the item at {head:#x} without a distinct "
                           "typed field or array element here. Use get_int or get_bytes for a raw read.")
    if not has_type:
        flags = ida_bytes.get_flags(ea)
        if not ida_bytes.is_data(flags) or not ida_bytes.has_any_name(flags):
            raise IDAError(f"Failed to get type information for variable at {ea:#x}")

        size = ida_bytes.get_item_size(ea)
        if size == 0:
            raise IDAError(f"Failed to get type information for variable at {ea:#x}")
    else:
        if tif.is_func():
            raise IDAError(f"Function at {ea:#x} has no global variable value")
        size = tif.get_size()
        if size == ida_typeinf.BADSIZE or size < 0:
            raise IDAError(f"Global at {ea:#x} has no known byte size")

    if size == 0 and tif.is_array() and tif.get_array_element().is_decl_char():
        raw = idaapi.get_strlit_contents(ea, -1, 0)
        if not raw:
            return "\"\""
        return_string = raw.decode("utf-8", errors="replace").strip()
        return f'"{return_string}"'
    elif size in (1, 2, 4, 8):
        return hex(read_int_bss_safe(ea, size))
    else:
        return " ".join(hex(x) for x in read_bytes_bss_safe(ea, size))


@tool
@idasync
def get_global_value(
    queries: Annotated[
        list[str] | str, "Global variable addresses or names to read values from"
    ],
) -> list[dict]:
    """Read static global variable values by address or name. A named data item without an explicit type uses its IDA item size. At an interior address, the start of an unambiguous struct field or array element uses its declared width, including named aggregate declarations spanning separate IDA data items. For padding or the middle of a scalar, request an explicit width with get_int or get_bytes. Functions, unsized types and unavailable bytes outside data, BSS and common segments return a per-query error."""
    from .utils import looks_like_address

    queries = normalize_list_input(queries)
    results = []

    for query in queries:
        try:
            ea = idaapi.BADADDR

            # Try as address first if it looks like one
            if looks_like_address(query):
                try:
                    ea = parse_address(query)
                except Exception:
                    ea = idaapi.BADADDR

            # Fall back to name lookup
            if ea == idaapi.BADADDR:
                ea = idaapi.get_name_ea(idaapi.BADADDR, query)

            if ea == idaapi.BADADDR:
                results.append({"query": query, "value": None, "error": "Not found"})
                continue

            value = get_global_variable_value_internal(ea)
            results.append({"query": query, "value": value, "error": None})
        except Exception as e:
            results.append({"query": query, "value": None, "error": str(e)})

    return results


# ============================================================================
# Batch Data Operations
# ============================================================================


@tool
@idasync
def patch(patches: list[MemoryPatch] | MemoryPatch) -> list[dict]:
    """Patch bytes at memory addresses with hex data"""
    if isinstance(patches, dict):
        patches = [patches]

    # Security: limit batch size
    if len(patches) > _MAX_BATCH_SIZE:
        from .sync import IDAError
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} patches per request")

    results = []

    for patch in patches:
        try:
            ea = parse_address(patch["addr"])
            data = bytes.fromhex(patch["data"])

            if len(data) > _MAX_READ_SIZE:
                raise ValueError(f"Patch size {len(data)} exceeds maximum of {_MAX_READ_SIZE} bytes")

            ida_bytes.patch_bytes(ea, data)
            results.append(
                {"addr": patch["addr"], "size": len(data), "ok": True, "error": None}
            )

        except Exception as e:
            results.append({"addr": patch.get("addr"), "size": 0, "error": str(e)})

    return results


@tool
@idasync
def put_int(
    items: Annotated[
        list[IntWrite] | IntWrite,
        "Integer write requests (ty, addr, value). value is a string; supports 0x.. and negatives",
    ],
) -> list[dict]:
    """Write integer values to memory addresses"""
    if isinstance(items, dict):
        items = [items]

    # Security: limit batch size
    if len(items) > _MAX_BATCH_SIZE:
        from .sync import IDAError
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results = []
    for item in items:
        addr = item.get("addr", "")
        ty = item.get("ty", "")
        value_text = item.get("value")

        try:
            bits, signed, byte_order, normalized = _parse_int_class(ty)
            value = _parse_int_value(value_text, signed, bits)
            size = bits // 8
            try:
                data = value.to_bytes(size, byte_order, signed=signed)
            except OverflowError:
                raise ValueError(f"Value {value_text} does not fit in {normalized}")

            ea = parse_address(addr)
            ida_bytes.patch_bytes(ea, data)
            results.append(
                {
                    "addr": addr,
                    "ty": normalized,
                    "value": str(value_text),
                    "ok": True,
                    "error": None,
                }
            )
        except Exception as e:
            results.append(
                {
                    "addr": addr,
                    "ty": ty,
                    "value": str(value_text) if value_text is not None else None,
                    "ok": False,
                    "error": str(e),
                }
            )

    return results
