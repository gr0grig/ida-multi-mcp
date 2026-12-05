from collections import deque
from itertools import islice
import zlib
from difflib import unified_diff
import json
import struct
import re
import ast
from typing import Annotated, Optional
import ida_hexrays
import ida_lines
import ida_funcs
import idaapi
import idautils
import ida_typeinf
import ida_nalt
import ida_kernwin
import ida_bytes
import ida_ida
import ida_entry
import ida_idaapi
import ida_xref
import ida_ua
import ida_name
import idc

from . import compat
from .rpc import tool
from .sync import CancelledError, idasync, tool_timeout
from .utils import (
    parse_address,
    normalize_list_input,
    normalize_dict_list,
    paginate,
    get_function,
    get_prototype,
    get_stack_frame_variables_internal,
    decompile_function_safe,
    DecompilationError,
    compact_whitespace,
    get_assembly_lines,
    get_all_xrefs,
    get_all_comments,
    iter_callees,
    iter_call_insns,
    extract_function_strings,
    Function,
    Argument,
    DisassemblyFunction,
    Xref,
    BasicBlock,
    StructFieldQuery,
    InsnPattern,
)

# ============================================================================
# Instruction Helpers
# ============================================================================

_IMM_SCAN_BACK_MAX = 15


def _decode_insn_at(ea: int) -> ida_ua.insn_t | None:
    insn = ida_ua.insn_t()
    if ida_ua.decode_insn(insn, ea) == 0:
        return None
    return insn


def _next_head(ea: int, end_ea: int) -> int:
    return ida_bytes.next_head(ea, end_ea)


def _operand_value(insn: ida_ua.insn_t, i: int) -> int | None:
    op = insn.ops[i]
    if op.type == ida_ua.o_void:
        return None
    if op.type in (ida_ua.o_mem, ida_ua.o_far, ida_ua.o_near, ida_ua.o_displ):
        return op.addr
    if op.type == ida_ua.o_reg:
        return op.reg
    if op.type == ida_ua.o_phrase:
        return op.phrase
    return op.value if op.type == ida_ua.o_imm else None


def _operand_type(insn: ida_ua.insn_t, i: int) -> int:
    return insn.ops[i].type


def _insn_mnem(insn: ida_ua.insn_t) -> str:
    try:
        return insn.get_canon_mnem().lower()
    except Exception:
        return ""


def _value_to_le_bytes(value: int) -> tuple[bytes, int, int] | None:
    if value < 0:
        if value >= -0x80000000:
            size = 4
            value &= 0xFFFFFFFF
        elif value >= -0x8000000000000000:
            size = 8
            value &= 0xFFFFFFFFFFFFFFFF
        else:
            return None
    else:
        if value <= 0xFFFFFFFF:
            size = 4
        elif value <= 0xFFFFFFFFFFFFFFFF:
            size = 8
        else:
            return None

    fmt = "<I" if size == 4 else "<Q"
    return struct.pack(fmt, value), size, value


def _value_candidates_for_immediate(value: int) -> list[tuple[int, int, bytes]]:
    candidates: list[tuple[int, int, bytes]] = []

    def add(size: int, signed_val: int):
        if size == 4:
            masked = signed_val & 0xFFFFFFFF
            if not (-0x80000000 <= signed_val <= 0x7FFFFFFF):
                return
            b = struct.pack("<I", masked)
        else:
            masked = signed_val & 0xFFFFFFFFFFFFFFFF
            if not (-0x8000000000000000 <= signed_val <= 0x7FFFFFFFFFFFFFFF):
                return
            b = struct.pack("<Q", masked)
        candidates.append((masked, size, b))

    add(4, value)
    add(8, value)
    return candidates


def _resolve_immediate_insn_start(
    match_ea: int,
    value: int,
    seg_start: int,
    alt_value: int | None = None,
) -> int | None:
    start_min = max(seg_start, match_ea - _IMM_SCAN_BACK_MAX)
    for start in range(match_ea, start_min - 1, -1):
        insn = _decode_insn_at(start)
        if insn is None:
            continue
        end_ea = start + insn.size
        if not (start <= match_ea < end_ea):
            continue
        for i in range(8):
            op_type = _operand_type(insn, i)
            if op_type == ida_ua.o_void:
                break
            if op_type != ida_ua.o_imm:
                continue
            op_val = _operand_value(insn, i)
            if op_val is None:
                continue
            if op_val == value or (alt_value is not None and op_val == alt_value):
                offb = getattr(insn.ops[i], "offb", 0)
                if offb and start + offb != match_ea:
                    continue
                return start
    return None

# ============================================================================
# Code Analysis & Decompilation
# ============================================================================


@tool
@idasync
@tool_timeout(90.0)
def decompile(
    addr: Annotated[str, "Function address, exact IDB name or undecorated C name from pseudocode"],
    match: Annotated[str, "Return a window around a literal substring in pseudocode"] = "",
    at_ea: Annotated[str, "Return a window for this exact address, including line annotations and nested ctree items"] = "",
    context_lines: Annotated[int, "Lines on either side of the selected line"] = 4,
    occurrence: Annotated[int, "One-based matching line to select"] = 1,
) -> dict:
    """Decompile one function to Hex-Rays pseudocode.

    Use match or at_ea for a pseudocode window and matching-line count. Requires the
    Hex-Rays decompiler. For many functions at once use decompile_to_file —
    decompiling in a loop blocks the instance for every other caller.
    Native failures include a failure object with the Hex-Rays code, reason and
    available address. A failed direct call can also include the callee and its prototype."""
    try:
        start = parse_address(addr, function_names=True)
        line_addresses = {} if at_ea else None
        code = decompile_function_safe(start, fresh=True, line_addresses=line_addresses, raise_errors=True)
        if code is None:
            return {"addr": addr, "code": None, "error": "Decompilation failed"}
        if not (match or at_ea):
            return {"addr": addr, "code": code}
        if (match and at_ea) or context_lines < 0 or occurrence < 1:
            raise ValueError("Choose one selector, nonnegative context_lines and positive occurrence")
        lines = code.split("\n")
        if match:
            hits = [i for i, line in enumerate(lines) if match in line]
        else:
            target = parse_address(at_ea)
            cfunc = ida_hexrays.decompile(start)
            cfunc.get_pseudocode()
            rows = {line for line, ea in line_addresses.items() if ea == target}
            for item in cfunc.treeitems:
                if item.ea == target:
                    coords = cfunc.find_item_coords(item)
                    if coords and 0 <= coords[1] < len(lines):
                        rows.add(coords[1])
            hits = sorted(rows)
        result = {"addr": addr, "code": "", "total_lines": len(lines), "matching_lines": len(hits)}
        if occurrence <= len(hits):
            line = hits[occurrence - 1]
            first = max(0, line - context_lines)
            end = min(len(lines), line + context_lines + 1)
            result.update(code="\n".join(lines[first:end]), first_line=first + 1, match_line=line + 1)
        return result
    except DecompilationError as e:
        return {"addr": addr, "code": None, "error": str(e), "failure": e.details}
    except Exception as e:
        return {"addr": addr, "code": None, "error": str(e)}


@tool
@idasync
@tool_timeout(90.0)
def disasm(
    addr: Annotated[str, "Function address, exact IDB name or undecorated C name from pseudocode"],
    max_instructions: Annotated[
        int, "Max instructions per function (default: 5000, max: 50000)"
    ] = 5000,
    offset: Annotated[int, "Skip first N instructions (default: 0)"] = 0,
    include_total: Annotated[
        bool, "Compute total instruction count (default: false)"
    ] = False,
) -> dict:
    """Disassemble a function. Include its declared argument and return types when available, even if IDA cannot calculate argument locations."""

    # Enforce max limit
    if max_instructions <= 0 or max_instructions > 50000:
        max_instructions = 50000
    if offset < 0:
        offset = 0


    try:
        start = parse_address(addr, function_names=True)
        func = idaapi.get_func(start)

        # Get segment info
        seg = idaapi.getseg(start)
        if not seg:
            return {
                "addr": addr,
                "asm": None,
                "error": "No segment found",
                "cursor": {"done": True},
            }

        segment_name = idaapi.get_segm_name(seg) if seg else "UNKNOWN"

        if func:
            # Function exists: disassemble function items starting from requested address
            func_name: str = ida_funcs.get_func_name(func.start_ea) or "<unnamed>"
            header_addr = start  # Use requested address, not function start
        else:
            # No function: disassemble sequentially from start address
            func_name = "<no function>"
            header_addr = start

        lines = []
        seen = 0
        total_count = 0
        more = False

        def _maybe_add(ea: int) -> bool:
            nonlocal seen, total_count, more
            if include_total:
                total_count += 1
            if seen < offset:
                seen += 1
                return True
            if len(lines) < max_instructions:
                line = ida_lines.generate_disasm_line(ea, 0)
                instruction = ida_lines.tag_remove(line) if line else ""
                lines.append(f"{ea:x}  {compact_whitespace(instruction)}")
                seen += 1
                return True
            more = True
            seen += 1
            return include_total

        if func:
            for ea in idautils.FuncItems(func.start_ea):
                if ea == idaapi.BADADDR:
                    continue
                if ea < start:
                    continue
                if not _maybe_add(ea):
                    break
        else:
            ea = start
            while ea < seg.end_ea:
                if ea == idaapi.BADADDR:
                    break
                if _decode_insn_at(ea) is None:
                    break
                if not _maybe_add(ea):
                    break
                ea = _next_head(ea, seg.end_ea)
                if ea == idaapi.BADADDR:
                    break

        if include_total and not more:
            more = total_count > offset + max_instructions

        lines_str = f"{func_name} ({segment_name} @ {hex(header_addr)}):"
        if lines:
            lines_str += "\n" + "\n".join(lines)

        rettype = None
        args: Optional[list[Argument]] = None
        stack_frame = None

        if func:
            tif = ida_typeinf.tinfo_t()
            if ida_nalt.get_tinfo(tif, func.start_ea) and tif.is_func():
                ftd = ida_typeinf.func_type_data_t()
                if tif.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS):
                    rettype = str(ftd.rettype)
                    args = [
                        Argument(name=(a.name or f"arg{i}"), type=str(a.type))
                        for i, a in enumerate(ftd)
                    ]
            stack_frame = get_stack_frame_variables_internal(func.start_ea, False)

        out: DisassemblyFunction = {
            "name": func_name,
            "start_ea": hex(header_addr),
            "lines": lines_str,
        }
        if stack_frame:
            out["stack_frame"] = stack_frame
        if rettype:
            out["return_type"] = rettype
        if args is not None:
            out["arguments"] = args

        return {
            "addr": addr,
            "asm": out,
            "instruction_count": len(lines),
            "total_instructions": total_count if include_total else None,
            "cursor": (
                {"next": offset + max_instructions}
                if more
                else {"done": True}
            ),
        }
    except Exception as e:
        return {
            "addr": addr,
            "asm": None,
            "error": str(e),
            "cursor": {"done": True},
        }


# ============================================================================
# Cross-Reference Analysis
# ============================================================================


@tool
@idasync
def xrefs_to(
    addrs: Annotated[list[str] | str, "Addresses to find cross-references to"],
    limit: Annotated[int, "Max xrefs per address (default: 100, max: 1000)"] = 100,
) -> list[dict]:
    """Get cross-references to specified addresses"""
    addrs = normalize_list_input(addrs)

    if limit <= 0 or limit > 1000:
        limit = 1000

    results = []

    for addr in addrs:
        try:
            xrefs = []
            more = False
            for xref in idautils.XrefsTo(parse_address(addr)):
                if len(xrefs) >= limit:
                    more = True
                    break
                xrefs.append(
                    Xref(
                        addr=hex(xref.frm),
                        type="code" if xref.iscode else "data",
                        fn=get_function(xref.frm, raise_error=False),
                    )
                )
            results.append({"addr": addr, "xrefs": xrefs, "more": more})
        except Exception as e:
            results.append({"addr": addr, "xrefs": None, "error": str(e)})

    return results


@tool
@idasync
def xrefs_from(
    addrs: Annotated[list[str] | str, "Addresses to find cross-references from"],
    limit: Annotated[int, "Max xrefs per address (default: 100, max: 1000)"] = 100,
) -> list[dict]:
    """Get cross-references from specified addresses (symmetric with xrefs_to).
    Returns outgoing code and data references for each address."""
    addrs = normalize_list_input(addrs)

    if limit <= 0 or limit > 1000:
        limit = 1000

    results = []

    for addr in addrs:
        try:
            xrefs = []
            more = False
            for xref in idautils.XrefsFrom(parse_address(addr)):
                if len(xrefs) >= limit:
                    more = True
                    break
                xrefs.append(
                    Xref(
                        addr=hex(xref.to),
                        type="code" if xref.iscode else "data",
                        fn=get_function(xref.to, raise_error=False),
                    )
                )
            results.append({"addr": addr, "xrefs": xrefs, "more": more})
        except Exception as e:
            results.append({"addr": addr, "xrefs": None, "error": str(e)})

    return results


@tool
@idasync
def xrefs_to_field(
    queries: list[StructFieldQuery] | StructFieldQuery,
    limit: Annotated[int, "Max xrefs per field (default: 100, max: 1000)"] = 100,
) -> list[dict]:
    """Get cross-references to structure fields"""
    if isinstance(queries, dict):
        queries = [queries]

    if limit <= 0 or limit > 1000:
        limit = 1000

    # Security: limit batch size
    from .utils import MAX_BATCH_SIZE
    if len(queries) > MAX_BATCH_SIZE:
        from .sync import IDAError
        raise IDAError(f"Batch too large: maximum {MAX_BATCH_SIZE} queries per request")

    results = []
    til = ida_typeinf.get_idati()
    if not til:
        return [
            {
                "struct": q.get("struct"),
                "field": q.get("field"),
                "xrefs": [],
                "error": "Failed to retrieve type library",
            }
            for q in queries
        ]

    for query in queries:
        struct_name = query.get("struct", "")
        field_name = query.get("field", "")

        try:
            tif = ida_typeinf.tinfo_t()
            if not tif.get_named_type(
                til, struct_name, ida_typeinf.BTF_STRUCT, True, False
            ):
                results.append(
                    {
                        "struct": struct_name,
                        "field": field_name,
                        "xrefs": [],
                        "error": f"Struct '{struct_name}' not found",
                    }
                )
                continue

            idx = ida_typeinf.get_udm_by_fullname(None, struct_name + "." + field_name)
            if idx == -1:
                results.append(
                    {
                        "struct": struct_name,
                        "field": field_name,
                        "xrefs": [],
                        "error": f"Field '{field_name}' not found in '{struct_name}'",
                    }
                )
                continue

            tid = tif.get_udm_tid(idx)
            if tid == ida_idaapi.BADADDR:
                results.append(
                    {
                        "struct": struct_name,
                        "field": field_name,
                        "xrefs": [],
                        "error": "Unable to get tid",
                    }
                )
                continue

            xrefs = []
            more = False
            xref: ida_xref.xrefblk_t
            for xref in idautils.XrefsTo(tid):
                if len(xrefs) >= limit:
                    more = True
                    break
                xrefs += [
                    Xref(
                        addr=hex(xref.frm),
                        type="code" if xref.iscode else "data",
                        fn=get_function(xref.frm, raise_error=False),
                    )
                ]
            results.append({"struct": struct_name, "field": field_name, "xrefs": xrefs, "more": more})
        except Exception as e:
            results.append(
                {
                    "struct": struct_name,
                    "field": field_name,
                    "xrefs": [],
                    "error": str(e),
                }
            )

    return results


# ============================================================================
# Call Graph Analysis
# ============================================================================


@tool
@idasync
def callees(
    addrs: Annotated[list[str] | str, "Function addresses to get callees for"],
    limit: Annotated[int, "Max callees per function (default: 200, max: 500)"] = 200,
) -> list[dict]:
    """List distinct call targets across all chunks of each function, including shared tails and calls through absolute import slots. An interior address selects its containing function. more is true only when another target exists."""
    addrs = normalize_list_input(addrs)

    if limit <= 0 or limit > 500:
        limit = 500

    results = []

    for fn_addr in addrs:
        try:
            func_start = parse_address(fn_addr)
            func = idaapi.get_func(func_start)
            if not func:
                results.append(
                    {"addr": fn_addr, "callees": None, "error": "No function found"}
                )
                continue
            rows = list(islice(iter_callees(func), limit + 1))

            results.append({
                "addr": fn_addr,
                "callees": rows[:limit],
                "more": len(rows) > limit,
            })
        except CancelledError:
            raise
        except Exception as e:
            results.append({"addr": fn_addr, "callees": None, "error": str(e)})

    return results


# ============================================================================
# Pattern Matching & Signature Tools
# ============================================================================


def _compile_search_pattern(pattern: str):
    # Never use parse_binpat_str here: it can open modal confirmation dialogs.
    # Build the byte/mask vectors ourselves for the public pattern syntax.
    token = r'(?:[0-9A-Fa-f]{1,2}|\?\??|L?"(?:[^"\\]|\\.)*")'
    if not isinstance(pattern, str) or not re.fullmatch(r'\s*' + token + r'(?:\s+' + token + r')*\s*', pattern):
        raise ValueError('Invalid byte pattern: use hex bytes, ?/?? wildcards, or quoted strings')
    data = bytearray()
    mask = bytearray()
    for match in re.finditer(token, pattern):
        value = match.group()
        if value in ('?', '??'):
            data.append(0)
            mask.append(0)
        elif '"' in value:
            wide = value.startswith('L')
            text = ast.literal_eval(value[1:] if wide else value)
            encoded = text.encode('utf-16le' if wide else 'utf-8')
            data.extend(encoded)
            mask.extend(b'\xff' * len(encoded))
        else:
            data.append(int(value, 16))
            mask.append(255)
    if not data:
        raise ValueError('Empty byte pattern')
    spec = ida_bytes.compiled_binpat_t()
    spec.bytes = bytes(data)
    spec.mask = bytes(mask)
    compiled = ida_bytes.compiled_binpat_vec_t()
    compiled.push_back(spec)
    return compiled


def _bin_search_address(start: int, end: int, compiled, flags: int) -> int:
    result = ida_bytes.bin_search(start, end, compiled, flags)
    # The compiled-pattern overload returns (address, pattern index) on IDA 9.
    return result[0] if isinstance(result, tuple) else result


@tool
@idasync
def find_bytes(
    patterns: Annotated[
        list[str] | str, "Byte patterns to search for (e.g. '48 8B ?? ??')"
    ],
    limit: Annotated[int, "Max matches per pattern (default: 1000, max: 10000)"] = 1000,
    offset: Annotated[int, "Skip first N matches (default: 0)"] = 0,
) -> list[dict]:
    """Search for byte patterns in the binary (supports wildcards with ??)"""
    # A single pattern may contain a quoted comma; the generic list normalizer
    # splits comma-separated strings and strips JSON quotes.
    patterns = [patterns] if isinstance(patterns, str) else patterns

    # Enforce max limit
    if limit <= 0 or limit > 10000:
        limit = 10000

    results = []
    for pattern in patterns:
        matches = []
        skipped = 0
        more = False
        try:
            # Parse the pattern
            compiled = _compile_search_pattern(pattern)
            flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW

            # Search with early exit
            ea = compat.inf_get_min_ea()
            max_ea = compat.inf_get_max_ea()
            while ea != idaapi.BADADDR:
                ea = _bin_search_address(
                    ea, max_ea, compiled, flags
                )
                if ea != idaapi.BADADDR:
                    if skipped < offset:
                        skipped += 1
                    else:
                        matches.append(hex(ea))
                        if len(matches) >= limit:
                            # Check if there's more
                            next_ea = _bin_search_address(
                                ea + 1, max_ea, compiled, flags
                            )
                            more = next_ea != idaapi.BADADDR
                            break
                    ea += 1
        except Exception as exc:
            results.append({"pattern": pattern, "matches": matches, "n": len(matches),
                            "cursor": {"done": True}, "error": str(exc)})
            continue

        if ida_kernwin.user_cancelled():
            # The deadline fired set_cancelled() while bin_search was running
            # and it bailed with BADADDR. Surface partial results with a
            # cancelled marker rather than claiming the scan finished.
            cursor = {"next": offset + len(matches), "cancelled": True}
        elif more:
            cursor = {"next": offset + limit}
        else:
            cursor = {"done": True}
        results.append(
            {
                "pattern": pattern,
                "matches": matches,
                "n": len(matches),
                "cursor": cursor,
            }
        )
    return results


# ============================================================================
# Control Flow Analysis
# ============================================================================


@tool
@idasync
def basic_blocks(
    addrs: Annotated[list[str] | str, "Function addresses to get basic blocks for"],
    max_blocks: Annotated[
        int, "Max basic blocks per function (default: 1000, max: 10000)"
    ] = 1000,
    offset: Annotated[int, "Skip first N blocks (default: 0)"] = 0,
) -> list[dict]:
    """Get control flow graph basic blocks for functions"""
    addrs = normalize_list_input(addrs)

    # Enforce max limit
    if max_blocks <= 0 or max_blocks > 10000:
        max_blocks = 10000

    results = []
    for fn_addr in addrs:
        try:
            ea = parse_address(fn_addr)
            func = idaapi.get_func(ea)
            if not func:
                results.append(
                    {
                        "addr": fn_addr,
                        "error": "Function not found",
                        "blocks": [],
                        "cursor": {"done": True},
                    }
                )
                continue

            flowchart = idaapi.FlowChart(func)
            all_blocks = []

            for block in flowchart:
                all_blocks.append(
                    BasicBlock(
                        start=hex(block.start_ea),
                        end=hex(block.end_ea),
                        size=block.end_ea - block.start_ea,
                        type=block.type,
                        successors=[hex(succ.start_ea) for succ in block.succs()],
                        predecessors=[hex(pred.start_ea) for pred in block.preds()],
                    )
                )

            # Apply pagination
            total_blocks = len(all_blocks)
            blocks = all_blocks[offset : offset + max_blocks]
            more = offset + max_blocks < total_blocks

            results.append(
                {
                    "addr": fn_addr,
                    "blocks": blocks,
                    "count": len(blocks),
                    "total_blocks": total_blocks,
                    "cursor": (
                        {"next": offset + max_blocks} if more else {"done": True}
                    ),
                    "error": None,
                }
            )
        except Exception as e:
            results.append(
                {
                    "addr": fn_addr,
                    "error": str(e),
                    "blocks": [],
                    "cursor": {"done": True},
                }
            )
    return results


# ============================================================================
# Search Operations
# ============================================================================


@tool
@idasync
def find(
    type: Annotated[
        str, "Search type: 'string', 'immediate', 'data_ref', or 'code_ref'"
    ],
    targets: Annotated[
        list[str | int] | str | int, "Search targets (strings, integers, or addresses)"
    ],
    limit: Annotated[int, "Max matches per target (default: 1000, max: 10000)"] = 1000,
    offset: Annotated[int, "Skip first N matches (default: 0)"] = 0,
) -> list[dict]:
    """Search for patterns in the binary (strings, immediate values, or references)"""
    if not isinstance(targets, list):
        targets = [targets]

    # Security: limit batch size
    from .utils import MAX_BATCH_SIZE
    if len(targets) > MAX_BATCH_SIZE:
        from .sync import IDAError
        raise IDAError(f"Batch too large: maximum {MAX_BATCH_SIZE} targets per request")

    # Enforce max limit to prevent token overflow
    if limit <= 0 or limit > 10000:
        limit = 10000

    results = []

    if type == "string":
        # Raw byte search for UTF-8 substrings across the binary
        for pattern in targets:
            pattern_str = str(pattern)
            pattern_bytes = pattern_str.encode("utf-8")
            if not pattern_bytes:
                results.append(
                    {
                        "query": pattern_str,
                        "matches": [],
                        "count": 0,
                        "cursor": {"done": True},
                        "error": "Empty pattern",
                    }
                )
                continue

            matches = []
            skipped = 0
            more = False
            try:
                ea = compat.inf_get_min_ea()
                max_ea = compat.inf_get_max_ea()
                compiled = _compile_search_pattern(pattern_bytes.hex(" "))
                flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW
                while ea != idaapi.BADADDR:
                    ea = _bin_search_address(
                        ea, max_ea, compiled, flags
                    )
                    if ea != idaapi.BADADDR:
                        if skipped < offset:
                            skipped += 1
                        else:
                            matches.append(hex(ea))
                            if len(matches) >= limit:
                                next_ea = _bin_search_address(
                                    ea + 1,
                                    max_ea,
                                    compiled,
                                    flags,
                                )
                                more = next_ea != idaapi.BADADDR
                                break
                        ea += 1
            except Exception as exc:
                results.append({"query": pattern_str, "matches": matches, "count": len(matches),
                                "cursor": {"done": True}, "error": str(exc)})
                continue

            if ida_kernwin.user_cancelled():
                cursor = {"next": offset + len(matches), "cancelled": True}
            elif more:
                cursor = {"next": offset + limit}
            else:
                cursor = {"done": True}
            results.append(
                {
                    "query": pattern_str,
                    "matches": matches,
                    "count": len(matches),
                    "cursor": cursor,
                    "error": None,
                }
            )

    elif type == "immediate":
        # Search for immediate values
        for value in targets:
            if isinstance(value, str):
                try:
                    value = int(value, 0)
                except ValueError:
                    results.append({"query": value, "matches": [], "count": 0,
                                    "cursor": {"done": True}, "error": "Invalid immediate value"})
                    continue

            matches = []
            skipped = 0
            more = False
            try:
                candidates = _value_candidates_for_immediate(value)
                if not candidates:
                    results.append(
                        {
                            "query": value,
                            "matches": [],
                            "count": 0,
                            "cursor": {"done": True},
                            "error": "Immediate out of range",
                        }
                    )
                    continue

                seen_insn = set()
                for seg_ea in idautils.Segments():
                    seg = idaapi.getseg(seg_ea)
                    if not seg or not (seg.perm & idaapi.SEGPERM_EXEC):
                        continue
                    for normalized, size, pattern_bytes in candidates:
                        compiled = _compile_search_pattern(pattern_bytes.hex(" "))
                        ea = seg.start_ea
                        while ea != idaapi.BADADDR and ea < seg.end_ea:
                            ea = _bin_search_address(
                                ea, seg.end_ea, compiled,
                                ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW
                            )
                            if ea == idaapi.BADADDR:
                                break

                            insn_start = _resolve_immediate_insn_start(
                                ea, value, seg.start_ea, normalized
                            )
                            if insn_start is not None and insn_start not in seen_insn:
                                seen_insn.add(insn_start)
                                if skipped < offset:
                                    skipped += 1
                                else:
                                    matches.append(hex(insn_start))
                                    if len(matches) > limit:
                                        more = True
                                        matches = matches[:limit]
                                        break

                            ea += 1

                        if more:
                            break
                    if more:
                        break
            except Exception as exc:
                results.append({"query": value, "matches": matches, "count": len(matches),
                                "cursor": {"done": True}, "error": str(exc)})
                continue

            if ida_kernwin.user_cancelled():
                cursor = {"next": offset + len(matches), "cancelled": True}
            elif more:
                cursor = {"next": offset + limit}
            else:
                cursor = {"done": True}
            results.append(
                {
                    "query": value,
                    "matches": matches,
                    "count": len(matches),
                    "cursor": cursor,
                    "error": None,
                }
            )

    elif type == "data_ref":
        # Find all data references to targets
        for target_str in targets:
            try:
                target = parse_address(str(target_str))
                gen = (hex(xref) for xref in idautils.DataRefsTo(target))
                # Skip offset items, take limit+1 to check more
                matches = list(islice(islice(gen, offset, None), limit + 1))
                more = len(matches) > limit
                if more:
                    matches = matches[:limit]

                results.append(
                    {
                        "query": str(target_str),
                        "matches": matches,
                        "count": len(matches),
                        "cursor": (
                            {"next": offset + limit} if more else {"done": True}
                        ),
                        "error": None,
                    }
                )
            except Exception as e:
                results.append(
                    {
                        "query": str(target_str),
                        "matches": [],
                        "count": 0,
                        "cursor": {"done": True},
                        "error": str(e),
                    }
                )

    elif type == "code_ref":
        # Find all code references to targets
        for target_str in targets:
            try:
                target = parse_address(str(target_str))
                gen = (hex(xref) for xref in idautils.CodeRefsTo(target, 0))
                # Skip offset items, take limit+1 to check more
                matches = list(islice(islice(gen, offset, None), limit + 1))
                more = len(matches) > limit
                if more:
                    matches = matches[:limit]

                results.append(
                    {
                        "query": str(target_str),
                        "matches": matches,
                        "count": len(matches),
                        "cursor": (
                            {"next": offset + limit} if more else {"done": True}
                        ),
                        "error": None,
                    }
                )
            except Exception as e:
                results.append(
                    {
                        "query": str(target_str),
                        "matches": [],
                        "count": 0,
                        "cursor": {"done": True},
                        "error": str(e),
                    }
                )

    else:
        results.append(
            {
                "query": None,
                "matches": [],
                "count": 0,
                "cursor": {"done": True},
                "error": f"Unknown search type: {type}",
            }
        )

    return results


def _resolve_insn_scan_ranges(pattern: dict, allow_broad: bool) -> tuple[list[tuple[int, int]], str | None]:
    func_addr = pattern.get("func")
    segment_name = pattern.get("segment")
    start_s = pattern.get("start")
    end_s = pattern.get("end")

    exec_segments = []
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if seg and (seg.perm & idaapi.SEGPERM_EXEC):
            exec_segments.append(seg)

    if func_addr is not None:
        try:
            ea = parse_address(func_addr)
            func = idaapi.get_func(ea)
            if not func:
                return [], f"Function not found at {func_addr}"
            return sorted(idautils.Chunks(func.start_ea)), None
        except Exception as e:
            return [], str(e)

    if segment_name is not None:
        for seg in exec_segments:
            if idaapi.get_segm_name(seg) == segment_name:
                return [(seg.start_ea, seg.end_ea)], None
        return [], f"Executable segment not found: {segment_name}"

    if start_s is not None or end_s is not None:
        if start_s is None:
            return [], "start is required when end is set"
        try:
            start_ea = parse_address(start_s)
            end_ea = parse_address(end_s) if end_s is not None else None
        except Exception as e:
            return [], str(e)

        if not exec_segments:
            return [], "No executable segments found"

        if end_ea is None:
            seg = idaapi.getseg(start_ea)
            if not seg or not (seg.perm & idaapi.SEGPERM_EXEC):
                return [], "start address not in executable segment"
            end_ea = seg.end_ea

        if end_ea <= start_ea:
            return [], "end must be greater than start"

        ranges = []
        for seg in exec_segments:
            seg_start = max(seg.start_ea, start_ea)
            seg_end = min(seg.end_ea, end_ea)
            if seg_end > seg_start:
                ranges.append((seg_start, seg_end))

        if not ranges:
            return [], "No executable ranges within start/end"

        return ranges, None

    if not allow_broad:
        return [], "Scope required: set func/segment/start/end or allow_broad=true"

    if not exec_segments:
        return [], "No executable segments found"

    return [(seg.start_ea, seg.end_ea) for seg in exec_segments], None


def _scan_insn_ranges(
    ranges: list[tuple[int, int]],
    mnem: str,
    op0_val: int | None,
    op1_val: int | None,
    op2_val: int | None,
    any_val: int | None,
    limit: int,
    offset: int,
    max_scan_insns: int,
) -> tuple[list[str], int, bool, dict | None]:
    matches: list[str] = []
    skipped = 0
    scanned = 0
    for start_ea, end_ea in ranges:
        ea = start_ea
        while ea < end_ea:
            if scanned >= max_scan_insns:
                return matches, scanned, True, {"resume_from": hex(ea), "offset": offset - skipped}

            scanned += 1

            insn = _decode_insn_at(ea) if ida_bytes.is_code(ida_bytes.get_flags(ea)) else None
            if insn is None:
                ea = _next_head(ea, end_ea)
                if ea == idaapi.BADADDR:
                    break
                continue

            if mnem and _insn_mnem(insn) != mnem:
                ea = _next_head(ea, end_ea)
                if ea == idaapi.BADADDR:
                    break
                continue

            match = True
            if op0_val is not None and _operand_value(insn, 0) != op0_val:
                match = False
            if op1_val is not None and _operand_value(insn, 1) != op1_val:
                match = False
            if op2_val is not None and _operand_value(insn, 2) != op2_val:
                match = False

            if any_val is not None and match:
                found_any = False
                for i in range(8):
                    if _operand_type(insn, i) == ida_ua.o_void:
                        break
                    if _operand_value(insn, i) == any_val:
                        found_any = True
                        break
                if not found_any:
                    match = False

            if match:
                if skipped < offset:
                    skipped += 1
                elif len(matches) == limit:
                    return matches, scanned, False, {"resume_from": hex(ea), "offset": 0}
                else:
                    matches.append(hex(ea))

            ea = _next_head(ea, end_ea)
            if ea == idaapi.BADADDR:
                break

    return matches, scanned, False, None


# ============================================================================
# Export Operations
# ============================================================================


def _abi_value(tif, loc):
    size = tif.get_size()
    row = {"type": str(tif), "size": size if size != idaapi.BADADDR else None}
    if tif.is_void() or loc.is_badloc() or row["size"] is None:
        return dict(row, location=None)
    row["location"] = ida_typeinf.print_argloc(loc, size)
    if loc.is_stkoff():
        row["location"] = "stack"
        row["stack_offset"] = loc.stkoff()
    if loc.is_scattered():
        parts = []
        for part in loc.scattered():
            piece = {"offset": part.off, "size": part.size,
                     "location": ida_typeinf.print_argloc(part, part.size)}
            if tif.is_struct():
                _, field = tif.get_udm_by_offset(8 * part.off)
                if field and field.offset <= 8 * part.off and 8 * (part.off + part.size) <= field.offset + field.size:
                    piece["field"] = field.name
            parts.append(piece)
        row["parts"] = parts
    return row


def _function_abi(func):
    tif = ida_typeinf.tinfo_t()
    details = ida_typeinf.func_type_data_t()
    if not ida_nalt.get_tinfo(tif, func.start_ea) or not tif.is_func():
        return {"error": "No stored function prototype"}
    located = tif.get_func_details(details)
    if not located and not tif.get_func_details(details, ida_typeinf.GTD_NO_ARGLOCS):
        return {"prototype": str(tif), "error": "Cannot read the function declaration"}
    def describe(ty, loc):
        return _abi_value(ty, loc) if located else {"type": str(ty), "location": None}
    return {"prototype": str(tif), "locations_available": bool(located),
            "return": describe(details.rettype, details.retloc),
            "arguments": [dict(describe(arg.type, arg.argloc), name=arg.name) for arg in details]}


@tool
@idasync
def export_funcs(
    addrs: Annotated[list[str] | str, "Function addresses to export"],
    format: Annotated[
        str, "Export format: json (default), c_header, prototypes, or abi (parameters and return locations)"
    ] = "json",
) -> dict:
    """Export function data (addresses, names, sizes, prototypes) in bulk.

    The abi format includes stack offsets, register locations and byte ranges of scattered return values.
    Prefer this over looping a per-function tool — one call instead of N round
    trips against a single-threaded IDA instance."""
    addrs = normalize_list_input(addrs)
    results = []

    for addr in addrs:
        try:
            ea = parse_address(addr)
            func = idaapi.get_func(ea)
            if not func:
                results.append({"addr": addr, "error": "Function not found"})
                continue

            if format == "abi":
                results.append(dict(_function_abi(func), addr=hex(func.start_ea), name=ida_funcs.get_func_name(func.start_ea)))
                continue

            func_data = {
                "addr": addr,
                "name": ida_funcs.get_func_name(func.start_ea),
                "prototype": get_prototype(func),
                "size": hex(ida_funcs.calc_func_size(func)),
                "comments": get_all_comments(ea),
            }

            if format == "c_header":
                tif = ida_typeinf.tinfo_t()
                if ida_nalt.get_tinfo(tif, func.start_ea):
                    identifier = re.sub(r'[^A-Za-z0-9_]', '_', func_data["name"])
                    if identifier and identifier[0].isdigit():
                        identifier = '_' + identifier
                    func_data["declaration"] = ida_typeinf.print_tinfo(
                        "", 0, 0, ida_typeinf.PRTYPE_1LINE, tif, identifier, ""
                    )

            if format == "json":
                func_data["asm"] = get_assembly_lines(ea)
                func_data["code"] = decompile_function_safe(ea)
                func_data["xrefs"] = get_all_xrefs(ea)

            results.append(func_data)

        except Exception as e:
            results.append({"addr": addr, "error": str(e)})

    if format == "c_header":
        # Generate C header file
        lines = ["// Auto-generated by ida-multi-mcp", ""]
        for func in results:
            if func.get("declaration"):
                lines.append(f"{func['declaration'].rstrip(';')};")
        return {"format": "c_header", "content": "\n".join(lines)}

    elif format == "prototypes":
        # Just prototypes
        prototypes = []
        for func in results:
            if "prototype" in func and func["prototype"]:
                prototypes.append(
                    {"name": func.get("name"), "prototype": func["prototype"]}
                )
        return {"format": "prototypes", "functions": prototypes}

    return {"format": "abi" if format == "abi" else "json", "functions": results}


# ============================================================================
# Graph Operations
# ============================================================================


@tool
@idasync
def callgraph(
    roots: Annotated[
        list[str] | str, "Root function addresses to start call graph traversal from"
    ],
    max_depth: Annotated[int, "Maximum depth for call graph traversal"] = 5,
    max_nodes: Annotated[int, "Max nodes across the graph (default: 1000, max: 100000)"] = 1000,
    max_edges: Annotated[int, "Max edges across the graph (default: 5000, max: 200000)"] = 5000,
    max_edges_per_func: Annotated[
        int, "Max edges per function (default: 200, max: 5000)"
    ] = 200,
) -> list[dict]:
    """Build a breadth-first graph of resolved calls between functions. Ordinary jumps and calls to local labels do not imply recursion. Depth 0 returns only the root. Edges connect returned nodes. per_func_capped reports omitted distinct targets at a node."""
    roots = normalize_list_input(roots)
    if max_depth < 0:
        max_depth = 0
    if max_nodes <= 0 or max_nodes > 100000:
        max_nodes = 100000
    if max_edges <= 0 or max_edges > 200000:
        max_edges = 200000
    if max_edges_per_func <= 0 or max_edges_per_func > 5000:
        max_edges_per_func = 5000
    results = []

    for root in roots:
        try:
            ea = parse_address(root)
            func = idaapi.get_func(ea)
            if not func:
                results.append(
                    {
                        "root": root,
                        "error": "Function not found",
                        "nodes": [],
                        "edges": [],
                    }
                )
                continue

            start = func.start_ea
            nodes = {start: {"addr": hex(start), "name": ida_funcs.get_func_name(start), "depth": 0}}
            pending = deque([start])
            edges = []
            per_func_capped = False
            limit_reason = None
            while pending and limit_reason is None:
                addr = pending.popleft()
                depth = nodes[addr]["depth"]
                if depth >= max_depth:
                    continue
                destinations = set()
                for target in iter_callees(idaapi.get_func(addr)):
                    target_ea = int(target["addr"], 16)
                    callee = idaapi.get_func(target_ea)
                    if callee is None:
                        continue
                    dest = callee.start_ea
                    if dest in destinations or (dest == addr and target_ea != addr):
                        continue
                    if len(destinations) == max_edges_per_func:
                        per_func_capped = True
                        break
                    if len(edges) == max_edges:
                        limit_reason = "edges"
                        break
                    if dest not in nodes:
                        if len(nodes) == max_nodes:
                            limit_reason = "nodes"
                            break
                        nodes[dest] = {"addr": hex(dest), "name": ida_funcs.get_func_name(dest),
                                       "depth": depth + 1}
                        pending.append(dest)
                    destinations.add(dest)
                    edges.append({"from": hex(addr), "to": hex(dest), "type": "call"})

            results.append(
                {
                    "root": root,
                    "nodes": list(nodes.values()),
                    "edges": edges,
                    "max_depth": max_depth,
                    "truncated": limit_reason is not None,
                    "limit_reason": limit_reason,
                    "max_nodes": max_nodes,
                    "max_edges": max_edges,
                    "max_edges_per_func": max_edges_per_func,
                    "per_func_capped": per_func_capped,
                    "error": None,
                }
            )

        except CancelledError:
            raise
        except Exception as e:
            results.append({"root": root, "error": str(e), "nodes": [], "edges": []})

    return results


# ============================================================================
# xref_query — unified xref query with direction + type filter
# ============================================================================


@tool
@idasync
def xref_query(
    queries: Annotated[list[dict] | dict,
        "Xref query: addr, direction (to/from/both), type_filter (code/data/all), offset, count"],
) -> list[dict]:
    """Query cross-references with direction and type filters.
    direction='to' finds refs TO addr, 'from' finds refs FROM addr, 'both' finds all.
    type_filter='code' shows only code xrefs, 'data' only data, 'all' shows both.
    Supports dedup and pagination."""
    queries = normalize_dict_list(queries)
    results = []

    for query in queries:
        addr_str = query.get("addr", "")
        direction = query.get("direction", "to")
        type_filter = query.get("type_filter", "all")
        offset = query.get("offset", 0)
        count = query.get("count", 100)

        try:
            ea = parse_address(addr_str)
            xrefs_raw: list[dict] = []
            seen: set[tuple] = set()

            if direction in ("to", "both"):
                for xref in idautils.XrefsTo(ea, 0):
                    key = ("to", xref.frm, ea, xref.iscode)
                    if key in seen:
                        continue
                    seen.add(key)
                    xtype = "code" if xref.iscode else "data"
                    if type_filter != "all" and xtype != type_filter:
                        continue
                    xrefs_raw.append({
                        "direction": "to", "from": hex(xref.frm), "to": hex(ea),
                        "type": xtype,
                        "fn": get_function(xref.frm, raise_error=False),
                    })

            if direction in ("from", "both"):
                for xref in idautils.XrefsFrom(ea, 0):
                    key = ("from", ea, xref.to, xref.iscode)
                    if key in seen:
                        continue
                    seen.add(key)
                    xtype = "code" if xref.iscode else "data"
                    if type_filter != "all" and xtype != type_filter:
                        continue
                    xrefs_raw.append({
                        "direction": "from", "from": hex(ea), "to": hex(xref.to),
                        "type": xtype,
                        "fn": get_function(xref.to, raise_error=False),
                    })

            page = paginate(xrefs_raw, offset, count)
            results.append({"addr": addr_str, **page})
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results


# ============================================================================
# insn_query — instruction search by mnemonic/operand
# ============================================================================


@tool
@idasync
@tool_timeout(120.0)
def insn_query(
    queries: Annotated[list[InsnPattern] | InsnPattern, "One instruction pattern or a batch"],
) -> list[dict]:
    """Search defined instruction heads by mnemonic and IDA operand value. Function scope includes all its chunks in address order. Merge next_cursor into the same query to continue after a page or scan limit, including empty pages. Example: {mnem: 'call', func: '0x401000'}."""
    queries = normalize_dict_list(queries)
    results = []

    for pattern in queries:
        mnem = str(pattern.get("mnem", "")).strip().lower()

        op0 = pattern.get("op0")
        op1 = pattern.get("op1")
        op2 = pattern.get("op2")
        op_any = pattern.get("op_any")

        try:
            offset = max(0, pattern.get("offset", 0))
            count = max(1, min(pattern.get("count", 500), 5000))
            scan_limit = max(1, min(pattern.get("max_scan_insns", 500_000), 2_000_000))
            op0, op1, op2, op_any = [int(value, 0) if isinstance(value, str) else value
                                    for value in (op0, op1, op2, op_any)]
            ranges, range_error = _resolve_insn_scan_ranges(
                pattern, allow_broad=pattern.get("allow_broad", not mnem)
            )
            if range_error:
                results.append({"pattern": pattern, "error": range_error, "matches": []})
                continue

            if pattern.get("resume_from") is not None:
                resume = parse_address(pattern["resume_from"])
                ranges = [(max(start, resume), end) for start, end in ranges if end > resume]
            matched_addrs, scanned, capped, cursor = _scan_insn_ranges(
                ranges, mnem, op0, op1, op2, op_any,
                limit=count, offset=offset, max_scan_insns=scan_limit,
            )

            matches = []
            scope = pattern.get("func")
            scoped_fn = get_function(parse_address(scope)) if scope is not None and matched_addrs else None
            for addr_hex in matched_addrs:
                ea = int(addr_hex, 16)
                matches.append({
                    "addr": addr_hex,
                    "disasm": compact_whitespace(idc.GetDisasm(ea)) if idaapi.is_loaded(ea) else None,
                    "fn": scoped_fn or get_function(ea, raise_error=False),
                })

            results.append({
                "pattern": pattern,
                "matches": matches,
                "count": len(matches),
                "more": cursor is not None,
                "next_cursor": cursor,
                "truncated": capped,
                "scanned": scanned,
            })
        except CancelledError:
            raise
        except Exception as e:
            results.append({"pattern": pattern, "error": str(e), "matches": []})

    return results


# ============================================================================
# analyze_batch — multi-function analysis in one call
# ============================================================================


def _review_cfunc(addr):
    ea = parse_address(addr)
    func = idaapi.get_func(ea)
    if func is None:
        raise ValueError(f"No function at {addr}")
    ida_hexrays.mark_cfunc_dirty(func.start_ea)
    cf = ida_hexrays.decompile(func.start_ea)
    if not cf:
        raise ValueError("Decompilation failed")
    cf.get_pseudocode()  # Final printing can add warnings.
    return cf


def _function_warnings(cf):
    return [{"id": int(w.id), "addr": hex(w.ea), "text": w.text} for w in cf.get_warnings()]


@tool
@idasync
@tool_timeout(180.0)
def analyze_batch(
    addrs: Annotated[list[str] | str, "Function addresses to analyze"],
    include_decompile: Annotated[bool, "Include pseudocode (default: true)"] = True,
    include_asm: Annotated[bool, "Include disassembly (default: false)"] = False,
    include_xrefs: Annotated[bool, "Include xrefs (default: true)"] = True,
    include_strings: Annotated[bool, "Include strings (default: true)"] = True,
    include_callees: Annotated[bool, "Include callees (default: true)"] = True,
    warnings_only: Annotated[bool, "Return one summary with warning-bearing functions and decompilation failures"] = False,
) -> list[dict]:
    """Analyze multiple functions in one call. Selectively include decompilation,
    disassembly, xrefs, strings, and callees per function. More efficient than
    calling analyze_function N times — single IDA round-trip."""
    addrs = normalize_list_input(addrs)

    if warnings_only:
        issues = []
        errors = []
        for addr in addrs:
            try:
                cf = _review_cfunc(addr)
                warnings = _function_warnings(cf)
                if warnings:
                    issues.append({"addr": hex(cf.entry_ea), "warnings": warnings})
            except CancelledError:
                raise
            except Exception as exc:
                errors.append({"addr": addr, "error": str(exc)})
        return [{"requested": len(addrs), "checked": len(addrs) - len(errors),
                 "functions_with_warnings": issues, "errors": errors}]

    from .api_composite import _analyze_function_internal

    results = []
    for addr_str in addrs:
        try:
            ea = parse_address(addr_str)
            result = _analyze_function_internal(ea, include_asm=include_asm)

            if not include_decompile:
                result.pop("decompiled", None)
                result.pop("decompile_truncated", None)
            if not include_xrefs:
                result.pop("xrefs", None)
            if not include_strings:
                result.pop("strings", None)
                result.pop("constants", None)
            if not include_callees:
                result.pop("callees", None)
                result.pop("callers", None)

            results.append(result)
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results


def _pack_snapshot(value):
    data = json.dumps(value, separators=(",", ":"), sort_keys=True)
    return zlib.compress(data.encode("ascii"), level=1)


def _referenced_layout(tif, cache):
    while tif.is_ptr_or_array():
        tif = tif.get_ptrarr_object()
    if not (tif.is_udt() or tif.is_enum()):
        return None
    name = str(tif)
    if name not in cache:
        if tif.is_udt():
            members = [(m.name, m.offset, m.size, str(m.type)) for m in tif.iter_udt()]
        else:
            members = [(m.name, m.value) for m in tif.iter_enum()]
        cache[name] = [tif.get_size(), members]
    return name, cache[name]


def _snapshot_function(cf, layout_cache):
    from .utils import local_id

    layouts = {}
    locals_ = {}
    calls = {}
    for var in cf.get_lvars():
        locals_.setdefault(local_id(cf.entry_ea, var), []).append({
            "name": var.name, "type": str(var.type()), "definition": hex(var.defea),
            "user_type": var.has_user_type})
        layout = _referenced_layout(var.type(), layout_cache)
        if layout:
            layouts[layout[0]] = layout[1]
    for item in cf.treeitems:
        if not item.is_expr():
            continue
        expr = item.cexpr
        layout = _referenced_layout(expr.type, layout_cache)
        if layout:
            layouts[layout[0]] = layout[1]
        if expr.op == ida_hexrays.cot_call:
            target = expr.x
            declared = idc.get_type(target.obj_ea) if target.op == ida_hexrays.cot_obj else None
            calls.setdefault(hex(expr.ea), []).append([str(target.type), declared])
    sections = {"prototype": str(cf.type), "locals": locals_, "layouts": layouts,
                "calls": calls, "warnings": _function_warnings(cf), "pseudocode": str(cf)}
    return {name: _pack_snapshot(value) for name, value in sections.items()}


def _snapshot_difference(section, old, new):
    before = json.loads(zlib.decompress(old))
    after = json.loads(zlib.decompress(new))
    if section == "pseudocode":
        return "\n".join(unified_diff(before.splitlines(), after.splitlines(),
                                      fromfile="before", tofile="after", lineterm=""))
    if isinstance(before, dict) and isinstance(after, dict):
        return {key: {"before": before.get(key), "after": after.get(key)}
                for key in sorted(before.keys() | after.keys()) if before.get(key) != after.get(key)}
    return {"before": before, "after": after}


@tool
@idasync
@tool_timeout(180.0)
def analysis_snapshot(
    action: Annotated[str, "capture, compare or details"],
    context_id: Annotated[str, "Owning py_context ID; one baseline per context"],
    addrs: Annotated[list[str] | str, "Functions for capture; omit when comparing the saved selection"] = "",
) -> dict:
    """Compare freshly decompiled functions with an in-memory baseline for this IDB.

    details takes one captured function and returns before/after differences in changed sections.

    Capture replaces the baseline only after every requested function succeeds.
    Compare reports changed sections and errors while retaining the original baseline.
    """
    from .api_python import _get_python_context

    context = _get_python_context(context_id)
    baseline = context.get("analysis_snapshot")
    if action == "compare":
        if not baseline or addrs:
            return {"error": "Compare requires a captured baseline and no addrs"}
        addresses = list(baseline)
    elif action == "details":
        addresses = normalize_list_input(addrs) if addrs else []
        if not baseline or len(addresses) != 1:
            return {"error": "Details requires one function from a captured baseline"}
    elif action == "capture":
        addresses = normalize_list_input(addrs) if addrs else []
        if not addresses:
            return {"error": "Capture requires at least one function address"}
    else:
        return {"error": "Expected capture, compare or details"}

    current = {}
    errors = []
    layout_cache = {}
    for addr in addresses:
        try:
            cf = _review_cfunc(addr)
            entry = hex(cf.entry_ea)
            if action == "details" and entry not in baseline:
                raise ValueError("Function is absent from baseline")
            if action == "compare" and entry != addr:
                raise ValueError("Original function entry no longer exists")
            current[entry] = _snapshot_function(cf, layout_cache)
        except CancelledError:
            raise
        except Exception as exc:
            errors.append({"addr": addr, "error": str(exc)})
    result = {"checked": len(current), "errors": errors}
    if action == "capture":
        if not errors:
            context["analysis_snapshot"] = current
        result["captured"] = not errors
    else:
        changed = []
        for addr, sections in current.items():
            differences = [k for k in sections if sections[k] != baseline[addr][k]]
            if differences:
                change = {"addr": addr, "sections": differences}
                if action == "details":
                    change["details"] = {k: _snapshot_difference(k, baseline[addr][k], sections[k])
                                         for k in differences}
                changed.append(change)
        result["changed"] = changed
    return result


# ============================================================================
# classify_functions — batch function classification
# ============================================================================


@tool
@idasync
@tool_timeout(120.0)
def classify_functions(
    addrs: Annotated[list[str] | str, "Function addresses (or '*' for all non-library functions)"] = "*",
    offset: Annotated[int, "Skip first N results (default: 0)"] = 0,
    count: Annotated[int, "Max results (default: 500, max: 5000)"] = 500,
) -> dict:
    """Classify functions as thunk/wrapper/leaf/dispatcher/complex based on
    size, call instruction count (including unresolved indirect calls), and flags. Use '*' (default) for all non-library
    functions. Returns paginated results sorted by address."""
    from .api_survey import _classify_func

    if count > 5000:
        count = 5000

    if isinstance(addrs, str) and addrs.strip() == "*":
        func_eas = []
        for ea in idautils.Functions():
            func = idaapi.get_func(ea)
            if func and func.flags & idaapi.FUNC_LIB:
                continue
            func_eas.append(ea)
    else:
        addrs_list = normalize_list_input(addrs)
        func_eas = [parse_address(a) for a in addrs_list]

    classified = []
    for ea in func_eas:
        func = idaapi.get_func(ea)
        if not func:
            continue
        callee_count = sum(1 for _ in iter_call_insns(func))
        ea = func.start_ea
        classified.append({
            "addr": hex(ea),
            "name": idaapi.get_func_name(ea) or "",
            "size": ida_funcs.calc_func_size(func),
            "type": _classify_func(func, callee_count),
        })

    page = paginate(classified, offset, count)
    page["total_classified"] = len(classified)
    return page


# ============================================================================
# func_profile — per-function metrics for analysis prioritization
# ============================================================================


@tool
@idasync
@tool_timeout(120.0)
def func_profile(
    addrs: Annotated[list[str] | str, "Function addresses (or '*' for all)"] = "*",
    offset: Annotated[int, "Skip first N (default: 0)"] = 0,
    count: Annotated[int, "Max results (default: 100, max: 1000)"] = 100,
    sort_by: Annotated[str, "Sort key: size, complexity, xref_count, callee_count, name (default: size)"] = "size",
    descending: Annotated[bool, "Sort descending (default: true)"] = True,
) -> dict:
    """Per-function profile: size, basic block count, cyclomatic complexity,
    call instruction count (callee_count, including unresolved indirect calls), incoming call references, and string count. Useful for prioritizing which
    functions to analyze deeply. Fills the gap between list_funcs (too little
    info) and analyze_function (too expensive per call)."""
    if count > 1000:
        count = 1000

    if isinstance(addrs, str) and addrs.strip() == "*":
        func_eas = list(idautils.Functions())
    else:
        addrs_list = normalize_list_input(addrs)
        func_eas = [parse_address(a) for a in addrs_list]

    profiles = []
    for ea in func_eas:
        func = idaapi.get_func(ea)
        if not func:
            continue

        ea = func.start_ea
        fc = idaapi.FlowChart(func)
        bb_count = 0
        edge_count = 0
        for block in fc:
            bb_count += 1
            for _ in block.succs():
                edge_count += 1
        complexity = edge_count - bb_count + 2

        # Single pass over XrefsTo: total xrefs and call-type (caller) xrefs.
        xref_count = 0
        caller_count = 0
        for x in idautils.XrefsTo(ea, 0):
            xref_count += 1
            if x.type in (idaapi.fl_CF, idaapi.fl_CN):
                caller_count += 1
        callee_count = sum(1 for _ in iter_call_insns(func))

        string_count = len(extract_function_strings(ea))

        profiles.append({
            "addr": hex(ea),
            "name": idaapi.get_func_name(ea) or "",
            "size": ida_funcs.calc_func_size(func),
            "basic_blocks": bb_count,
            "complexity": complexity,
            "xref_count": xref_count,
            "callee_count": callee_count,
            "caller_count": caller_count,
            "string_count": string_count,
        })

    sort_keys = {"size": "size", "complexity": "complexity", "xref_count": "xref_count",
                 "callee_count": "callee_count", "name": "name"}
    key = sort_keys.get(sort_by, "size")
    if key == "name":
        profiles.sort(key=lambda p: p["name"].lower(), reverse=descending)
    else:
        profiles.sort(key=lambda p: p.get(key, 0), reverse=descending)

    page = paginate(profiles, offset, count)
    page["total_profiled"] = len(profiles)
    return page
