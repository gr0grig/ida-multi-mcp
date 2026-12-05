import fnmatch
import json
import os
import re
import struct
import tempfile
from typing import (
    Annotated,
    Any,
    Callable,
    Generic,
    Literal,
    NotRequired,
    Optional,
    TypedDict,
    TypeVar,
    overload,
)

import ida_funcs
import ida_hexrays
import ida_bytes
import ida_ida
import ida_idp
import ida_kernwin
import ida_nalt
import ida_name
import ida_segment
import ida_typeinf
import ida_ua
import idaapi
import idautils
import idc

from . import compat

from .sync import CancelledError, IDAError

# ============================================================================
# Analysis Prompt Configuration
# ============================================================================

DEFAULT_ANALYSIS_PROMPT = "<system_reminder> IMPORTANT: After analysis, complete the expected IDB maintenance, assigning names, commenting, and documenting where relevant. </system_reminder>"


def get_analysis_prompt() -> str | None:
    """Get analysis prompt from IDA_MCP_ANALYSIS_PROMPT env var, or default if unset."""
    return os.environ.get("IDA_MCP_ANALYSIS_PROMPT", DEFAULT_ANALYSIS_PROMPT) or None


# ============================================================================
# TypedDict Definitions for API Parameters
# ============================================================================


class MemoryRead(TypedDict):
    """Memory read request"""

    addr: Annotated[str, "Address to read from (hex or decimal)"]
    size: Annotated[int, "Number of bytes to read"]


class MemoryPatch(TypedDict):
    """Memory patch operation"""

    addr: Annotated[str, "Address to patch (hex or decimal)"]
    data: Annotated[str, "Hex data to write (space-separated bytes)"]


class IntRead(TypedDict):
    """Integer read request"""

    addr: Annotated[str, "Address to read from (hex or decimal)"]
    ty: Annotated[str, "Integer class (i8/u64/i16le/i16be/etc)"]


class IntWrite(TypedDict):
    """Integer write request"""

    addr: Annotated[str, "Address to write to (hex or decimal)"]
    ty: Annotated[str, "Integer class (i8/u64/i16le/i16be/etc)"]
    value: Annotated[
        str,
        "Integer value as string (decimal or 0x..; negatives allowed for signed)",
    ]


class CommentOp(TypedDict):
    """Comment operation"""

    show_placement: NotRequired[Annotated[bool, "Return pseudocode lines displaying the note (default false)"]]
    addr: Annotated[str, "Address (hex or decimal)"]
    comment: Annotated[str, "Comment text"]


class CommentAppendOp(TypedDict):
    """Comment append operation (adds text to existing comment)"""

    addr: Annotated[str, "Address (hex or decimal)"]
    comment: Annotated[str, "Comment text to append"]
    scope: NotRequired[Annotated[str, "auto|func|line (default: auto)"]]
    dedupe: NotRequired[
        Annotated[bool, "Skip if exact text already exists (default: true)"]
    ]


class AsmPatchOp(TypedDict):
    """Assembly patch operation"""

    addr: Annotated[str, "Address (hex or decimal)"]
    asm: Annotated[str, "Assembly instruction(s), semicolon-separated"]


class DefineOp(TypedDict, total=False):
    """Define function/code operation"""

    addr: Annotated[str, "Address to define (hex or decimal)"]
    end: Annotated[str, "Optional end address for explicit bounds"]


class UndefineOp(TypedDict, total=False):
    """Undefine operation (convert items back to raw bytes)"""

    addr: Annotated[str, "Address to undefine (hex or decimal)"]
    end: Annotated[str, "Optional end address"]
    size: Annotated[int, "Optional size in bytes"]


class FunctionRename(TypedDict):
    """Function rename operation"""

    addr: Annotated[str, "Function address (hex or decimal)"]
    name: Annotated[str, "New function name"]


class GlobalRename(TypedDict):
    """Global variable rename operation"""

    old: Annotated[str, "Current global name or hex address of the data object"]
    new: Annotated[str, "New variable name"]


class LocalRename(TypedDict):
    """Local variable rename operation"""

    func_addr: Annotated[str, "Function address containing the local variable"]
    old: Annotated[str, "Current variable name or local_id from list_locals"]
    new: Annotated[str, "New variable name"]


class StackRename(TypedDict):
    """Stack variable rename operation"""

    func_addr: Annotated[str, "Function address containing the stack variable"]
    old: Annotated[str, "Current variable name"]
    new: Annotated[str, "New variable name"]


class RenameBatch(TypedDict, total=False):
    """Batch rename operations across all entity types"""

    func: Annotated[
        list[FunctionRename] | FunctionRename | None, "Function rename operations"
    ]
    data: Annotated[
        list[GlobalRename] | GlobalRename | None,
        "Global/data variable rename operations",
    ]
    local: Annotated[
        list[LocalRename] | LocalRename | None, "Local variable rename operations"
    ]
    stack: Annotated[
        list[StackRename] | StackRename | None, "Stack variable rename operations"
    ]


class StructFieldQuery(TypedDict):
    """Struct field query for xrefs"""

    struct: Annotated[str, "Structure name"]
    field: Annotated[str, "Field name"]


class ListQuery(TypedDict, total=False):
    """Pagination query for listing operations"""

    filter: Annotated[str, "Optional glob pattern to filter results"]
    offset: Annotated[int, "Starting index (default: 0)"]
    count: Annotated[int, "Maximum number of results (default: 50, 0 for all)"]


class BreakpointOp(TypedDict):
    """Debugger breakpoint operation"""

    addr: Annotated[str, "Breakpoint address (hex or decimal)"]
    enabled: Annotated[bool, "Enable (true) or disable (false)"]


class InsnPattern(TypedDict, total=False):
    """Instruction pattern for operand search"""

    mnem: Annotated[str, "Instruction mnemonic to match"]
    op0: Annotated[int | str, "First operand value, integer or hexadecimal string"]
    op1: Annotated[int | str, "Second operand value, integer or hexadecimal string"]
    op2: Annotated[int | str, "Third operand value, integer or hexadecimal string"]
    op_any: Annotated[int | str, "Match any operand value, integer or hexadecimal string"]
    func: Annotated[str | int, "Function name or address to scope the scan"]
    segment: Annotated[str, "Segment name to scope the scan"]
    start: Annotated[str | int, "Inclusive start address"]
    end: Annotated[str | int, "Exclusive end address"]
    max_scan_insns: Annotated[
        int, "Item heads to inspect per request (default 500000, maximum 2000000)"
    ]
    allow_broad: Annotated[
        bool,
        "Allow a global scan. Defaults to true for queries without a mnemonic.",
    ]
    offset: Annotated[int, "Number of matches to skip"]
    count: Annotated[int, "Maximum returned matches (default 500, maximum 5000)"]
    resume_from: Annotated[str | int, "Inclusive address from next_cursor, within the original scope"]


class NumberConversion(TypedDict, total=False):
    """Number conversion request"""

    text: Annotated[str, "Number string to convert"]
    size: Annotated[int, "Byte size for conversion (omit for auto)"]


class StructRead(TypedDict, total=False):
    """Structure read request

    Address is required. Struct name is optional - if omitted, will attempt
    to auto-detect from type information already applied at the address.
    """

    addr: Annotated[str, "Memory address (hex or decimal)"]
    struct: Annotated[NotRequired[str], "Record name, optionally prefixed with struct, class or union (auto-detect if omitted)"]


class TypeEdit(TypedDict, total=False):
    """Type application operation"""

    addr: Annotated[str, "Memory address"]
    name: Annotated[str, "Variable/function name"]
    ty: Annotated[str, "Type name or declaration"]
    kind: Annotated[str, "Type of entity (auto-detected if omitted)"]
    signature: Annotated[str, "Function signature (for kind=function)"]
    variable: Annotated[str, "Local variable name (for kind=local)"]
    local_id: Annotated[str, "Definition and storage identifier returned by list_locals"]
    struct: Annotated[str, "Named structure for kind=field"]
    field: Annotated[str, "Direct member name for kind=field"]
    expected_type: Annotated[str, "Expected current member type as printed by ida://struct/{name}"]
    preview: Annotated[bool, "Preview a field layout or global resize without modifying the IDB"]
    offset: Annotated[int, "Global preview byte offset from the data item start; follow next_offset"]
    allow_resize: Annotated[bool, "Explicitly allow a change of member width or layout"]


class StackVarDecl(TypedDict):
    """Stack variable declaration"""

    addr: Annotated[str, "Function address"]
    offset: Annotated[str, "Frame offset in bytes, as reported by stack_frame"]
    name: Annotated[str, "Variable name"]
    ty: Annotated[str, "Type name"]


class StackVarDelete(TypedDict):
    """Stack variable deletion"""

    addr: Annotated[str, "Function address"]
    name: Annotated[str, "Variable name"]


# ============================================================================
# TypedDict Definitions for Results
# ============================================================================


class Metadata(TypedDict):
    path: str
    module: str
    base: str
    size: str
    md5: str
    sha256: str
    crc32: str
    filesize: str


class Function(TypedDict):
    addr: str
    name: str
    size: str


class ConvertedNumber(TypedDict):
    decimal: str
    hexadecimal: str
    bytes: str
    ascii: Optional[str]
    binary: str


class Global(TypedDict):
    addr: str
    name: str


class Import(TypedDict):
    addr: str
    imported_name: str
    module: str


class String(TypedDict):
    addr: str
    length: int
    string: str


class Segment(TypedDict):
    name: str
    start: str
    end: str
    size: str
    permissions: str


class DisassemblyLine(TypedDict):
    segment: NotRequired[str]
    addr: str
    label: NotRequired[str]
    instruction: str
    comments: NotRequired[list[str]]


class Argument(TypedDict):
    name: str
    type: str


class StackFrameVariable(TypedDict):
    name: str
    offset: str
    size: str
    type: str


class DisassemblyFunction(TypedDict):
    name: str
    start_ea: str
    return_type: NotRequired[str]
    arguments: NotRequired[list[Argument]]
    stack_frame: list[StackFrameVariable]
    lines: list[DisassemblyLine]


class Xref(TypedDict):
    addr: str
    type: str
    fn: Optional[Function]


class StructureMember(TypedDict):
    bit_offset: int
    bit_size: int
    name: str
    offset: str
    size: str
    type: str


class StructureDefinition(TypedDict):
    name: str
    size: str
    members: list[StructureMember]


class RegisterValue(TypedDict):
    name: str
    value: str


class ThreadRegisters(TypedDict):
    thread_id: int
    registers: list[RegisterValue]


class Breakpoint(TypedDict):
    addr: str
    enabled: bool
    condition: Optional[str]


class FunctionAnalysis(TypedDict):
    addr: str
    name: Optional[str]
    code: Optional[str]
    asm: Optional[str]
    xto: list[Xref]
    xfrom: list[Xref]
    callees: list[dict]
    callers: list[Function]
    strings: list[String]
    constants: list[dict]
    blocks: list[dict]
    error: Optional[str]
    prompt: Optional[str]


class PatternMatch(TypedDict):
    pattern: str
    matches: list[str]
    count: int


class CodePattern(TypedDict):
    mnemonic: str
    operands: NotRequired[list[str]]


class BasicBlock(TypedDict):
    start: str
    end: str
    size: int
    type: int
    successors: list[str]
    predecessors: list[str]


T = TypeVar("T")


class Page(TypedDict, Generic[T]):
    data: list[T]
    next_offset: Optional[int]


# ============================================================================
# Helper Functions
# ============================================================================


def get_image_size() -> int:
    try:
        info = idaapi.get_inf_structure()
        omin_ea = info.omin_ea
        omax_ea = info.omax_ea
    except AttributeError:
        import ida_ida

        omin_ea = compat.inf_get_omin_ea()
        omax_ea = compat.inf_get_omax_ea()
    image_size = omax_ea - omin_ea
    header = idautils.peutils_t().header()
    if header and header[:4] == b"PE\0\0":
        image_size = struct.unpack("<I", header[0x50:0x54])[0]
    return image_size


_MAX_ADDRESS = 0xFFFFFFFFFFFFFFFF  # 64-bit max


def resolve_function_name(name: str) -> int:
    """Resolve an exact IDB name or a typed C function's undecorated spelling."""
    bad = idaapi.BADADDR
    ea = idaapi.get_name_ea(bad, name)
    if ea != bad or not name.isidentifier():
        return ea
    cc = ida_typeinf.CM_CC_CDECL
    tif = ida_typeinf.tinfo_t()
    decorated = ida_typeinf.decorate_name(name, True, cc, tif)
    if not decorated or decorated == name:
        return bad
    ea = idaapi.get_name_ea(bad, decorated)
    fn = ida_funcs.get_func(ea) if ea != bad else None
    if fn is None or fn.start_ea != ea or not ida_nalt.get_tinfo(tif, ea):
        return bad
    details = ida_typeinf.func_type_data_t()
    if not tif.get_func_details(details):
        return bad
    actual_cc = details.get_explicit_cc()
    if ida_typeinf.decorate_name(decorated, False, actual_cc, tif) == name:
        return ea
    return bad


def parse_address(addr: str | int, *, function_names: bool = False) -> int:
    if isinstance(addr, int):
        result = addr
    else:
        text = addr.strip()
        try:
            result = int(text, 0)
        except ValueError:
            ea = resolve_function_name(text) if function_names else idaapi.get_name_ea(idaapi.BADADDR, text)
            if ea != idaapi.BADADDR:
                result = ea
            else:
                for ch in text:
                    if ch not in "0123456789abcdefABCDEF":
                        raise IDAError(f"Not found: {addr!r}")
                raise IDAError(f"Failed to parse address (missing 0x prefix): {addr}")

    # Security: validate address range to prevent integer overflow in IDA C APIs
    if result < 0 or result > _MAX_ADDRESS:
        raise IDAError(f"Address out of range: must be 0..0x{_MAX_ADDRESS:X}")
    return result


def _zero_fill_end(ea: int, stop_at_unavailable: bool) -> int:
    seg = ida_segment.getseg(ea)
    if seg is None or seg.type not in (ida_segment.SEG_DATA, ida_segment.SEG_BSS, ida_segment.SEG_COMM):
        if stop_at_unavailable:
            return ea
        raise ValueError(f"No loaded byte at {ea:#x} in the static IDB")
    return seg.end_ea


def enclosing_named_aggregate(head):
    """Return the preceding, explicitly typed object if it covers this entire IDA item."""
    index = ida_name.get_nlist_idx(head)
    if not index or (index < ida_name.get_nlist_size() and ida_name.get_nlist_ea(index) == head):
        return None
    base = ida_name.get_nlist_ea(index - 1)
    owner = ida_typeinf.tinfo_t()
    if (not ida_nalt.is_userti(base) or not ida_nalt.get_tinfo(owner, base)
            or not (owner.is_array() or owner.is_udt())):
        return None
    seg = ida_segment.getseg(base)
    size = owner.get_size()
    if seg and 0 < size <= seg.end_ea - base and head + ida_bytes.get_item_size(head) <= base + size:
        return base, owner
    return None


def static_object_type(ea):
    """Resolve the declared object at a data address, including distinct interior members."""
    head = ida_bytes.get_item_head(ea)
    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, head):
        return _type_at_offset(tif, ea - head)
    flags = ida_bytes.get_flags(head)
    if not (ida_bytes.is_data(flags) or ida_bytes.is_unknown(flags)):
        return None
    aggregate = enclosing_named_aggregate(head)
    if aggregate is None:
        return None
    base, owner = aggregate
    field = _type_at_offset(owner, ea - base)
    if field is None:
        raise ValueError(f"Address {ea:#x} is inside the aggregate at {base:#x} without a distinct "
                         "typed field or array element here. Use get_int or get_bytes for a raw read.")
    next_index = ida_name.get_nlist_idx(ea)
    if next_index < ida_name.get_nlist_size():
        boundary = ida_name.get_nlist_ea(next_index)
        if ea < boundary < ea + field.get_size():
            raise ValueError(f"Inferred field at {ea:#x} crosses the named object at {boundary:#x}. "
                             "Use get_int or get_bytes for a raw read.")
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


def read_bytes_bss_safe(ea: int, size: int, *, stop_at_unavailable: bool = False) -> bytes:
    """Read bytes from the IDB, substituting zeros for unloaded BSS bytes."""
    if size <= 0:
        return b""
    # IDA can return 0xFF for an unloaded byte. Only the validity mask
    # distinguishes that byte from an initialized 0xFF.
    block = ida_bytes.get_bytes_and_mask(ea, size)
    if block is not None:
        data, mask = block
        if len(data) == size and len(mask) >= (size + 7) // 8:
            valid = int.from_bytes(mask, "little")
            missing = ~valid & ((1 << size) - 1)
            if not missing:
                return data
            # Validate each segment containing missing bytes once, including gaps
            # after an otherwise valid zero-filled range.
            while missing:
                offset = (missing & -missing).bit_length() - 1
                end = min(_zero_fill_end(ea + offset, stop_at_unavailable) - ea, size)
                if end == offset:
                    size = offset
                    data = data[:size]
                    break
                missing &= (-1 << end)
            if not valid:
                return bytes(size)
            return bytes(byte if mask[i // 8] & (1 << (i % 8)) else 0
                         for i, byte in enumerate(data))
    out = bytearray(size)
    zero_fill_end = ea
    for offset in range(size):
        current_ea = ea + offset
        if ida_bytes.is_loaded(current_ea):
            out[offset] = ida_bytes.get_byte(current_ea)
        elif current_ea >= zero_fill_end:
            zero_fill_end = _zero_fill_end(current_ea, stop_at_unavailable)
            if zero_fill_end == current_ea:
                return bytes(out[:offset])
    return bytes(out)


def read_int_bss_safe(ea: int, size: int) -> int:
    """Read a sized integer, treating unloaded BSS bytes as zero."""
    if size not in (1, 2, 4, 8):
        raise ValueError(f"unsupported integer size: {size}")
    if not all(ida_bytes.is_loaded(ea + i) for i in range(size)):
        return int.from_bytes(read_bytes_bss_safe(ea, size), "big" if ida_ida.inf_is_be() else "little")
    if size == 1:
        return ida_bytes.get_byte(ea)
    if size == 2:
        return ida_bytes.get_word(ea)
    if size == 4:
        return ida_bytes.get_dword(ea)
    return ida_bytes.get_qword(ea)


MAX_BATCH_SIZE = 500  # Security: prevent DoS via unbounded batch requests


def normalize_list_input(value: list | str, max_items: int = MAX_BATCH_SIZE) -> list:
    """Normalize input to list - accepts list or comma-separated string.

    Args:
        value: Input value (list or comma-separated string)
        max_items: Maximum number of items allowed (default: MAX_BATCH_SIZE)

    Raises:
        ValueError: If result exceeds max_items
    """
    if isinstance(value, list):
        result = value
    elif isinstance(value, str):
        result = [item.strip() for item in value.split(",") if item.strip()]
    else:
        result = [value]

    if len(result) > max_items:
        raise ValueError(f"Batch too large: {len(result)} items exceeds maximum of {max_items}")
    return result


def normalize_dict_list(
    value: list[dict] | dict | str | list[str] | Any,
    string_parser: Optional[Callable[[str], dict]] = None,
    max_items: int = MAX_BATCH_SIZE,
) -> list[dict]:
    """Normalize input to list[dict] with optional string parsing

    Args:
        value: Input value (dict, list[dict], str, list[str], or any)
        string_parser: Optional function to convert string → dict
                      If None, strings → empty dict
        max_items: Maximum number of items allowed (default: MAX_BATCH_SIZE)

    Raises:
        ValueError: If result exceeds max_items

    Flow:
        dict → [dict]
        str → split by ',' → list[str] → map(string_parser) → list[dict]
        list[str] → map(string_parser) → list[dict]
        list[dict] → list[dict]
        Any → [{}]
    """
    def _check(result: list[dict]) -> list[dict]:
        if len(result) > max_items:
            raise ValueError(f"Batch too large: {len(result)} items exceeds maximum of {max_items}")
        return result

    if isinstance(value, dict):
        return [value]
    elif isinstance(value, list):
        if not value:
            return [{}]
        # Check if list[str] or list[dict]
        if all(isinstance(item, dict) for item in value):
            return _check(value)
        elif all(isinstance(item, str) for item in value):
            # list[str] → map with parser
            if string_parser:
                return _check([string_parser(s.strip()) for s in value if s.strip()])
            return [{}]
        else:
            # Mixed types - filter dicts only
            return _check([item for item in value if isinstance(item, dict)] or [{}])
    elif isinstance(value, str):
        # Try JSON parse first
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return [parsed]
            elif isinstance(parsed, list):
                return _check(parsed)
        except (json.JSONDecodeError, ValueError):
            pass

        # Not JSON - split by comma and parse
        parts = [s.strip() for s in value.split(",") if s.strip()]
        if not parts:
            return [{}]

        if string_parser:
            return _check([string_parser(part) for part in parts])
        return [{}]
    else:
        # Any other type → empty dict
        return [{}]


def looks_like_address(s: str) -> bool:
    """Check if string looks like an address (0x prefix or all hex chars)"""
    if s.startswith("0x") or s.startswith("0X"):
        return True
    # All hex chars and at least 4 chars → likely address
    if len(s) >= 4 and all(c in "0123456789abcdefABCDEF" for c in s):
        return True
    return False


@overload
def get_function(addr: int, *, raise_error: Literal[True]) -> Function: ...


@overload
def get_function(addr: int) -> Function: ...


@overload
def get_function(addr: int, *, raise_error: Literal[False]) -> Optional[Function]: ...


def get_function(addr, *, raise_error=True):
    fn = idaapi.get_func(addr)
    if fn is None:
        if raise_error:
            raise IDAError(f"No function found at address {hex(addr)}")
        return None

    try:
        name = fn.get_name()
    except AttributeError:
        name = ida_funcs.get_func_name(fn.start_ea)

    # Always report the canonical entry point: callers pass arbitrary
    # addresses inside the function (e.g. xref sources).
    return Function(addr=hex(fn.start_ea), name=name, size=hex(ida_funcs.calc_func_size(fn)))


def get_prototype(fn: ida_funcs.func_t) -> Optional[str]:
    try:
        prototype: ida_typeinf.tinfo_t = fn.get_prototype()
        if prototype is not None:
            return str(prototype)
        else:
            return None
    except AttributeError:
        try:
            return idc.get_type(fn.start_ea)
        except Exception:
            tif = ida_typeinf.tinfo_t()
            if ida_nalt.get_tinfo(tif, fn.start_ea):
                return str(tif)
            return None
    except Exception as e:
        print(f"Error getting function prototype: {e}")
        return None


DEMANGLED_TO_EA = {}


def create_demangled_to_ea_map():
    for ea in idautils.Functions():
        demangled = idaapi.demangle_name(idc.get_name(ea, 0), idaapi.MNG_NODEFINIT)
        if demangled:
            DEMANGLED_TO_EA[demangled] = ea


def get_type_by_name(type_name: str) -> ida_typeinf.tinfo_t:
    # 8-bit integers
    if type_name in ("int8", "__int8", "int8_t", "char", "signed char"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT8)
    elif type_name in ("uint8", "__uint8", "uint8_t", "unsigned char", "byte", "BYTE"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT8)
    # 16-bit integers
    elif type_name in (
        "int16",
        "__int16",
        "int16_t",
        "short",
        "short int",
        "signed short",
        "signed short int",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT16)
    elif type_name in (
        "uint16",
        "__uint16",
        "uint16_t",
        "unsigned short",
        "unsigned short int",
        "word",
        "WORD",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT16)
    # 32-bit integers
    elif type_name in (
        "int32",
        "__int32",
        "int32_t",
        "int",
        "signed int",
        "long",
        "long int",
        "signed long",
        "signed long int",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT32)
    elif type_name in (
        "uint32",
        "__uint32",
        "uint32_t",
        "unsigned int",
        "unsigned long",
        "unsigned long int",
        "dword",
        "DWORD",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT32)
    # 64-bit integers
    elif type_name in (
        "int64",
        "__int64",
        "int64_t",
        "long long",
        "long long int",
        "signed long long",
        "signed long long int",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT64)
    elif type_name in (
        "uint64",
        "__uint64",
        "uint64_t",
        "unsigned int64",
        "unsigned long long",
        "unsigned long long int",
        "qword",
        "QWORD",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT64)
    # 128-bit integers
    elif type_name in ("int128", "__int128", "int128_t", "__int128_t"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT128)
    elif type_name in (
        "uint128",
        "__uint128",
        "uint128_t",
        "__uint128_t",
        "unsigned int128",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT128)
    # Floating point types
    elif type_name in ("float",):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_FLOAT)
    elif type_name in ("double",):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_DOUBLE)
    elif type_name in ("long double", "ldouble"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_LDOUBLE)
    # Boolean type
    elif type_name in ("bool", "_Bool", "boolean"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_BOOL)
    # Void type
    elif type_name in ("void",):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_VOID)
    # Named types
    tif = ida_typeinf.tinfo_t()
    if tif.get_named_type(None, type_name, ida_typeinf.BTF_STRUCT):
        return tif
    if tif.get_named_type(None, type_name, ida_typeinf.BTF_TYPEDEF):
        return tif
    if tif.get_named_type(None, type_name, ida_typeinf.BTF_ENUM):
        return tif
    if tif.get_named_type(None, type_name, ida_typeinf.BTF_UNION):
        return tif
    if tif := ida_typeinf.tinfo_t(type_name, None, ida_typeinf.PT_SIL):
        return tif

    raise IDAError(f"Unable to retrieve {type_name} type info object")


def paginate(data: list[T], offset: int, count: int) -> Page[T]:
    # Security: validate pagination parameters
    offset = max(0, offset)
    count = max(0, count)
    if count == 0:
        count = len(data)
    next_offset = offset + count
    if next_offset >= len(data):
        next_offset = None
    return {
        "data": data[offset : offset + count],
        "next_offset": next_offset,
    }


_MAX_PATTERN_LENGTH = 500


def pattern_filter(data: list[T], pattern: str, key: str) -> list[T]:
    if not pattern:
        return data

    # Security: limit pattern length to prevent ReDoS
    if len(pattern) > _MAX_PATTERN_LENGTH:
        raise IDAError(f"Pattern too long: maximum {_MAX_PATTERN_LENGTH} characters")

    regex = None
    use_glob = False

    # Regex pattern: /pattern/flags
    if pattern.startswith("/") and pattern.count("/") >= 2:
        last_slash = pattern.rfind("/")
        body = pattern[1:last_slash]
        flag_str = pattern[last_slash + 1 :]

        flags = 0
        for ch in flag_str:
            if ch == "i":
                flags |= re.IGNORECASE
            elif ch == "m":
                flags |= re.MULTILINE
            elif ch == "s":
                flags |= re.DOTALL

        try:
            regex = re.compile(body, flags or re.IGNORECASE)
        except re.error:
            regex = None
    # Glob pattern: contains * or ?
    elif "*" in pattern or "?" in pattern:
        use_glob = True

    def get_value(item) -> str:
        try:
            v = item[key]
        except Exception:
            v = getattr(item, key, "")
        return "" if v is None else str(v)

    def matches(item) -> bool:
        text = get_value(item)
        if regex is not None:
            return bool(regex.search(text))
        if use_glob:
            return fnmatch.fnmatch(text.lower(), pattern.lower())
        return pattern.lower() in text.lower()

    return [item for item in data if matches(item)]


def refresh_decompiler_widget():
    widget = ida_kernwin.get_current_widget()
    if widget is not None:
        vu = ida_hexrays.get_widget_vdui(widget)
        if vu is not None:
            vu.refresh_ctext()


def refresh_decompiler_ctext(fn_addr: int):
    error = ida_hexrays.hexrays_failure_t()
    cfunc: ida_hexrays.cfunc_t = ida_hexrays.decompile_func(
        fn_addr, error, ida_hexrays.DECOMP_WARNINGS
    )
    if cfunc:
        cfunc.refresh_func_ctext()


def get_stack_frame_variables_internal(
    fn_addr: int, raise_error: bool
) -> list[StackFrameVariable]:
    from .sync import ida_major

    if ida_major < 9:
        return []

    func = idaapi.get_func(fn_addr)
    if not func:
        if raise_error:
            raise IDAError(f"No function found at address {fn_addr}")
        return []

    tif = ida_typeinf.tinfo_t()
    if not tif.get_type_by_tid(func.frame) or not tif.is_udt():
        return []

    members: list[StackFrameVariable] = []
    udt = ida_typeinf.udt_type_data_t()
    tif.get_udt_details(udt)
    for udm in udt:
        if not udm.is_gap():
            name = udm.name
            offset = udm.offset // 8
            size = udm.size // 8
            type = str(udm.type)
            members.append(
                StackFrameVariable(
                    name=name, offset=hex(offset), size=hex(size), type=type
                )
            )
    return members


_STRING_OR_SPACES_RE = re.compile(
    r'"(?:[^"\\]|\\.)*"'
    r"|'(?:[^'\\]|\\.)*'"
    r"|[ \t]{2,}"
)


def compact_whitespace(line: str) -> str:
    """Collapse runs of internal spaces while preserving string literals."""
    stripped = line.lstrip(" \t")
    if not stripped:
        return line
    lead = line[: len(line) - len(stripped)]

    def _repl(match: re.Match[str]) -> str:
        text = match.group()
        if text[0] in ('"', "'"):
            return text
        return " "

    return lead + _STRING_OR_SPACES_RE.sub(_repl, stripped)


def has_subscript_in_name(name: str) -> bool:
    return "[" in name or "]" in name


def local_id(ea, var):
    if var.is_stk_var():
        loc = f"s{var.get_stkoff():x}"
    elif var.is_reg1():
        loc = f"r{var.get_reg1()}"
    elif var.is_reg2():
        loc = f"r{var.get_reg1()},{var.get_reg2()}"
    else:
        loc = ida_hexrays.print_vdloc(var.location, var.width)
    return f"{ea:x}:{var.defea:x}:{loc}"


class DecompilationError(IDAError):
    def __init__(self, message, failure):
        super().__init__(message)
        self.details = {"code": failure.code, "reason": failure.desc()}
        ea = failure.errea
        if ea == idaapi.BADADDR:
            return
        self.details["ea"] = hex(ea)
        if failure.code != ida_hexrays.MERR_BADCALL or not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            return
        self.details["instruction"] = idc.generate_disasm_line(ea, 0)
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea) or not ida_idp.is_call_insn(insn):
            return
        if not any(op.type in (ida_ua.o_near, ida_ua.o_far) for op in insn.ops):
            return
        targets = {x.to for x in idautils.XrefsFrom(ea, 0) if x.type in (idaapi.fl_CF, idaapi.fl_CN)}
        if len(targets) == 1:
            target = targets.pop()
            self.details["direct_callee"] = {
                "addr": hex(target), "name": idc.get_name(target), "prototype": idc.get_type(target),
            }


def decompile_checked(addr: int, *, fresh: bool = False):
    """Decompile a function and raise IDAError on failure."""
    if not ida_hexrays.init_hexrays_plugin():
        raise IDAError("Hex-Rays decompiler is not available")
    hf = ida_hexrays.hexrays_failure_t()
    flags = ida_hexrays.DECOMP_NO_CACHE if fresh else 0
    cfunc = ida_hexrays.decompile(addr, hf, flags)
    if not cfunc:
        if hf.code == ida_hexrays.MERR_LICENSE:
            raise DecompilationError(
                "Decompiler license is not available. Use `disasm` to get the assembly code instead.", hf
            )

        message = f"Decompilation failed at {hex(addr)}"
        reason = hf.desc()
        if reason:
            message += f": {reason}"
        if hf.errea != idaapi.BADADDR:
            message += f" (address: {hex(hf.errea)})"
        if hf.code == ida_hexrays.MERR_FUNCSIZE:
            func = ida_funcs.get_func(addr)
            kib = (ida_funcs.calc_func_size(func) + 1023) // 1024 if func else None
            message += ". Raise MAX_FUNCSIZE in this instance with ida_settings(action='set') and retry."
            if kib:
                message += f" The function occupies {kib} KiB rounded up."
        raise DecompilationError(message, hf)
    return cfunc


def decompile_function_safe(
    ea: int, *, fresh: bool = False, line_addresses: Optional[dict[int, int]] = None,
    raise_errors: bool = False,
) -> Optional[str]:
    """Render a function, optionally refreshing its cached ctree before review."""
    import ida_lines
    import ida_kernwin

    try:
        if fresh and ida_hexrays.init_hexrays_plugin():
            func = ida_funcs.get_func(ea)
            if func:
                ida_hexrays.mark_cfunc_dirty(func.start_ea, False)
        cfunc = decompile_checked(ea)
        sv = cfunc.get_pseudocode()
        lines = []
        for sl in sv:
            sl: ida_kernwin.simpleline_t
            item = ida_hexrays.ctree_item_t()
            line_ea = None
            if cfunc.get_line_item(sl.line, 0, False, None, item, None):
                tree_item = item.it
                if tree_item is not None and tree_item.ea != idaapi.BADADDR:
                    line_ea = tree_item.ea
            text = compact_whitespace(ida_lines.tag_remove(sl.line))
            if line_ea is not None:
                if line_addresses is not None:
                    line_addresses[len(lines)] = line_ea
                lines.append(f"{text} /*{line_ea:#x}*/")
            else:
                lines.append(text)
        return "\n".join(lines)
    except Exception:
        if raise_errors:
            raise
        return None


def get_assembly_lines(ea: int) -> str:
    """Get assembly lines for a function in compact string format"""
    func = idaapi.get_func(ea)
    if not func:
        return ""

    func_name: str = ida_funcs.get_func_name(func.start_ea) or "<unnamed>"

    # Get segment from first instruction
    first_seg = idaapi.getseg(func.start_ea)
    segment_name = idaapi.get_segm_name(first_seg) if first_seg else "UNKNOWN"

    # Build compact string format
    lines_str = f"{func_name} ({segment_name} @ {hex(func.start_ea)}):"

    for item_ea in idautils.FuncItems(func.start_ea):
        mnem = idc.print_insn_mnem(item_ea) or ""
        ops = []
        for n in range(8):
            if idc.get_operand_type(item_ea, n) == idaapi.o_void:
                break
            ops.append(idc.print_operand(item_ea, n) or "")
        instruction = compact_whitespace(f"{mnem} {', '.join(ops)}".rstrip())
        lines_str += f"\n{item_ea:x}  {instruction}"

    return lines_str


def get_all_xrefs(ea: int) -> dict:
    """Get all xrefs to and from an address"""
    return {
        "to": [
            {"addr": hex(x.frm), "type": "code" if x.iscode else "data"}
            for x in idautils.XrefsTo(ea, 0)
        ],
        "from": [
            {"addr": hex(x.to), "type": "code" if x.iscode else "data"}
            for x in idautils.XrefsFrom(ea, 0)
        ],
    }


def get_all_comments(ea: int) -> dict:
    """Get all comments for an address"""
    func = idaapi.get_func(ea)
    if not func:
        return {}

    comments = {}
    for item_ea in idautils.FuncItems(func.start_ea):
        cmt = idaapi.get_cmt(item_ea, False)
        if cmt:
            comments[hex(item_ea)] = {"regular": cmt}
        cmt = idaapi.get_cmt(item_ea, True)
        if cmt:
            if hex(item_ea) not in comments:
                comments[hex(item_ea)] = {}
            comments[hex(item_ea)]["repeatable"] = cmt
    return comments


def iter_call_insns(func):
    """Yield decoded call instructions from all chunks, including indirect calls."""
    for ea in idautils.FuncItems(func.start_ea):
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            continue
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) and ida_idp.is_call_insn(insn):
            yield insn


def iter_callees(func):
    """Yield distinct resolved call targets across every chunk of a function."""
    seen = set()
    for insn in iter_call_insns(func):
        ea = insn.ea
        op = insn.ops[0]
        if op.type == ida_ua.o_mem:
            # Preserve the import slot for a call through an absolute memory operand.
            targets = [next(iter(idautils.DataRefsFrom(ea)), op.addr)]
        else:
            targets = [x.to for x in idautils.XrefsFrom(ea, 0)
                       if x.type in (idaapi.fl_CF, idaapi.fl_CN)]
            if not targets and op.type in (ida_ua.o_near, ida_ua.o_far, ida_ua.o_imm):
                targets = [op.value if op.type == ida_ua.o_imm else op.addr]
        for target in targets:
            if target in seen:
                continue
            seen.add(target)
            name = idc.get_name(target)
            if name is not None:
                yield {"addr": hex(target), "name": name,
                       "type": "internal" if ida_funcs.get_func(target) is not None else "external"}


def get_callees(addr: str) -> list[dict]:
    """Get callees for a single function address."""
    try:
        func = idaapi.get_func(parse_address(addr))
        return list(iter_callees(func)) if func else []
    except CancelledError:
        raise
    except Exception:
        return []


def iter_function_entries(ea: int):
    """Yield the entry of each IDA function that owns this instruction."""
    chunk = ida_funcs.get_fchunk(ea)
    if chunk is None:
        return
    if chunk.flags & ida_funcs.FUNC_TAIL:
        yield from ida_funcs.func_parent_iterator_t(chunk)
    else:
        yield chunk.start_ea


def get_callers(addr: str, limit: int = 50) -> list[Function]:
    """Get callers for a single function address"""
    try:
        callers = {}
        for xref in idautils.XrefsTo(parse_address(addr), 0):
            if xref.type not in (idaapi.fl_CF, idaapi.fl_CN):
                continue
            for entry in iter_function_entries(xref.frm):
                if len(callers) >= limit:
                    break
                if entry not in callers:
                    callers[entry] = get_function(entry)
            if len(callers) >= limit:
                break

        return list(callers.values())
    except CancelledError:
        raise
    except Exception:
        return []


def get_xrefs_from_internal(ea: int) -> list[Xref]:
    """Get all xrefs from an address"""
    xrefs = []
    for xref in idautils.XrefsFrom(ea, 0):
        xrefs.append(
            Xref(
                addr=hex(xref.to),
                type="code" if xref.iscode else "data",
                fn=get_function(xref.to, raise_error=False),
            )
        )
    return xrefs


def extract_function_strings(ea: int) -> list[String]:
    """Extract string references from a function"""
    func = idaapi.get_func(ea)
    if not func:
        return []

    strings = []
    for item_ea in idautils.FuncItems(func.start_ea):
        for xref in idautils.XrefsFrom(item_ea, 0):
            if not xref.iscode:
                # Check if target is a string
                str_type = ida_nalt.get_str_type(xref.to)
                if str_type != ida_nalt.STRTYPE_C:
                    continue
                try:
                    str_content = idc.get_strlit_contents(xref.to)
                    if str_content:
                        strings.append(
                            String(
                                addr=hex(xref.to),
                                length=len(str_content),
                                string=str_content.decode("utf-8", errors="replace"),
                            )
                        )
                except Exception:
                    pass
    return strings


def extract_function_constants(ea: int) -> list[dict]:
    """Extract immediate constants from a function"""
    func = idaapi.get_func(ea)
    if not func:
        return []

    constants = []
    for item_ea in idautils.FuncItems(func.start_ea):
        insn = idaapi.insn_t()
        if idaapi.decode_insn(insn, item_ea) > 0:
            for op in insn.ops:
                if op.type == idaapi.o_imm:
                    constants.append(
                        {
                            "addr": hex(item_ea),
                            "value": hex(op.value),
                            "decimal": op.value,
                        }
                    )
    return constants


# ============================================================================
# Large Output Handling
# ============================================================================


def handle_large_output(result: Any, line_threshold: int = 3000) -> Any:
    """
    Handle potentially large outputs by writing to temp file if needed.

    Args:
        result: The result object to check
        line_threshold: Number of lines above which to write to file (default: 3000)

    Returns:
        Either the original result or a dict with file path if written to file
    """
    try:
        serialized = json.dumps(result, indent=2)
        line_count = serialized.count("\n") + 1

        if line_count > line_threshold:
            fd, temp_path = tempfile.mkstemp(
                suffix=".json", prefix="ida_mcp_", text=True
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(serialized)

                return {
                    "type": "file_reference",
                    "path": temp_path,
                    "line_count": line_count,
                    "message": f"Output too large ({line_count} lines), written to file",
                }
            except Exception:
                os.close(fd)
                raise

        return result

    except Exception:
        return result
