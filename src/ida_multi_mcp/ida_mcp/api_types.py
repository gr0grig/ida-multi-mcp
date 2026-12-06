from typing import Annotated
import struct
import hashlib
import re
import ida_lines
import ida_pro

import ida_typeinf
import ida_hexrays
import ida_nalt
import ida_bytes
import ida_frame
import ida_idp
import ida_ua
import ida_auto
import ida_funcs
import ida_ida
import idaapi
import idautils
import idc

from . import compat

from .rpc import tool
from .sync import IDAError, idasync, ida_major
from .utils import (
    normalize_list_input,
    normalize_dict_list,
    parse_address,
    decompile_checked,
    local_id,
    get_type_by_name,
    StructureMember,
    StructureDefinition,
    StructRead,
    static_object_type,
    TypeEdit,
    read_bytes_bss_safe,
    read_int_bss_safe,
)


# ============================================================================
# Type Declaration
# ============================================================================


def _invalidate_type_users():
    if ida_hexrays.init_hexrays_plugin():
        ida_hexrays.clear_cached_cfuncs()


@tool
@idasync
def declare_type(
    decls: Annotated[list[str] | str, "C type declarations"],
    language: Annotated[str, "Declaration language: c (default) or c++"] = "c",
) -> list[dict]:
    """Declare C or C++ types (structs, unions, enums, typedefs) into the IDB.

    Pass one C declaration block as a string, or a list of blocks for a batch.
    Commas in parameter lists, enums and C++ base declarations are preserved.
    Select language='c++' for C++ syntax such as an ellipsis-only callback.
    This requires a registered IDA C++ parser. The default uses IDA's C parser.
    Returns a result per input with the declaration and any parser error count.
    Completing a forward declaration refreshes its layout in subsequent decompilations.
    Apply a declared type to an address with set_type."""
    decls = normalize_list_input([decls] if isinstance(decls, str) else decls)
    results = []
    parsed = False

    for decl in decls:
        try:
            if language == "c++":
                import ida_srclang

                errors = ida_srclang.parse_decls_for_srclang(
                    ida_srclang.SRCLANG_CPP, ida_typeinf.get_idati(), decl, False
                )
                if errors == -1:
                    results.append({"decl": decl, "error": "No IDA C++ parser is registered"})
                    continue
            elif language == "c":
                errors = ida_typeinf.parse_decls(None, decl, None, ida_typeinf.HTI_DCL)
            else:
                results.append({"decl": decl, "error": "language must be 'c' or 'c++'"})
                continue
            # A parser can install an earlier definition from a block even if
            # it reports an error later in the same block.
            parsed = True
            if errors:
                results.append(
                    {"decl": decl, "error": f"Failed to parse (error count: {errors})"}
                )
            else:
                results.append({"decl": decl, "ok": True})
        except Exception as e:
            results.append({"decl": decl, "error": str(e)})

    if parsed:
        _invalidate_type_users()
    return results


# ============================================================================
# Structure Operations
# ============================================================================


def _read_bitfield(addr, bit_offset, width, unsigned):
    """Read only the bytes spanned by a bitfield. A zero-width member aligns the next field."""
    if not width:
        return None
    first_bit = bit_offset % 8
    byte_count = (first_bit + width + 7) // 8
    big_endian = ida_ida.inf_is_be()
    data = read_bytes_bss_safe(addr, byte_count)
    word = int.from_bytes(data, "big" if big_endian else "little")
    shift = byte_count * 8 - first_bit - width if big_endian else first_bit
    value = (word >> shift) & ((1 << width) - 1)
    signed = value
    if not unsigned and value & (1 << (width - 1)):
        signed -= 1 << width
    return f"0x{value:0{(width + 3) // 4}X} ({signed})"


@tool
@idasync
def read_struct(queries: list[StructRead] | StructRead) -> list[dict]:
    """Reads struct type definition and parses actual memory values at the
    given address as instances of that struct type.

    If struct name is not provided, attempts to auto-detect from address.
    Auto-detection uses the record at that address, including nested records and
    elements of typed arrays spanning separate IDA data items.

    Bitfields include bit_offset and bit_size. Their values use the declared
    width and signedness. A zero-width alignment field has a null value.
    Pointer values use the field's declared storage width and target byte order,
    including mixed-width and segmented pointers. The hex value is the stored representation. Failed member reads include an error and retain their value placeholder. Records with read failures report unreadable_members.
    """

    queries = normalize_dict_list(queries)

    results = []
    for query in queries:
        addr_str = query.get("addr", "")
        struct_name = query.get("struct", "")

        try:
            # Parse address - this is required
            if not addr_str:
                results.append(
                    {
                        "addr": None,
                        "struct": struct_name,
                        "members": None,
                        "error": "Address is required for reading struct fields",
                    }
                )
                continue

            try:
                addr = parse_address(addr_str)
            except Exception:
                results.append(
                    {
                        "addr": addr_str,
                        "struct": struct_name,
                        "members": None,
                        "error": f"Failed to resolve address: {addr_str}",
                    }
                )
                continue

            if struct_name:
                tif = ida_typeinf.tinfo_t()
                if not tif.get_named_type(None, struct_name):
                    tag, _, name = struct_name.strip().partition(" ")
                    if (tag not in ("struct", "union", "class")
                            or not tif.get_named_type(None, name.strip())
                            or not tif.is_udt()
                            or tif.is_union() != (tag == "union")):
                        raise ValueError(f"Struct '{struct_name}' not found")
            else:
                tif = ida_typeinf.tinfo_t()
                if not ida_nalt.get_tinfo(tif, addr) or not tif.is_udt():
                    tif = static_object_type(addr)
                while tif is not None and tif.is_array():
                    tif = tif.get_array_element()
                if tif is None or not tif.is_udt():
                    results.append({"addr": addr_str, "struct": None, "members": None,
                                    "error": "No struct specified and could not auto-detect from address"})
                    continue
                struct_name = tif.get_type_name() or tif.dstr()

            udt_data = ida_typeinf.udt_type_data_t()
            if not tif.get_udt_details(udt_data):
                results.append(
                    {
                        "addr": addr_str,
                        "struct": struct_name,
                        "members": None,
                        "error": "Failed to get struct details",
                    }
                )
                continue

            members = []
            unreadable = 0
            for member in udt_data:
                bit_offset = member.begin()
                offset = bit_offset // 8
                member_type = member.type._print()
                member_name = member.name
                member_size = member.type.get_size()

                # Read memory value at member address
                member_addr = addr + offset
                is_bitfield = member.type.is_bitfield()
                read_error = None
                try:
                    if is_bitfield:
                        details = ida_typeinf.bitfield_type_data_t()
                        if not member.type.get_bitfield_details(details):
                            raise ValueError("Missing bitfield type information")
                        value_str = _read_bitfield(member_addr, bit_offset, member.size, details.is_unsigned)
                    elif member.type.is_ptr():
                        if member_size <= 0 or member_size == ida_typeinf.BADSIZE:
                            raise ValueError("Missing pointer storage size")
                        raw = read_bytes_bss_safe(member_addr, member_size)
                        value = int.from_bytes(raw, "big" if ida_ida.inf_is_be() else "little")
                        value_str = f"0x{value:0{member_size * 2}X}"
                    elif member.type.is_floating() and member_size in (4, 8):
                        raw = read_int_bss_safe(member_addr, member_size)
                        value = struct.unpack('<f' if member_size == 4 else '<d',
                                              raw.to_bytes(member_size, 'little'))[0]
                        value_str = repr(value)
                    elif member_size in (1, 2, 4, 8) and (member.type.is_integral() or member.type.is_enum()):
                        value = read_int_bss_safe(member_addr, member_size)
                        signed = value
                        if member.type.is_signed() and value & (1 << (member_size * 8 - 1)):
                            signed -= 1 << (member_size * 8)
                        value_str = f"0x{value:0{member_size * 2}X} ({signed})"
                    else:
                        bytes_data = [
                            f"{byte:02X}"
                            for byte in read_bytes_bss_safe(member_addr, min(member_size, 16))
                        ]
                        value_str = f"[{' '.join(bytes_data)}{'...' if member_size > 16 else ''}]"
                except Exception as exc:
                    value_str = "<failed to read>"
                    read_error = str(exc) or type(exc).__name__
                    unreadable += 1

                member_info = {
                    "offset": f"0x{offset:08X}",
                    "type": member_type,
                    "name": member_name,
                    "size": member_size,
                    "value": value_str,
                }

                if read_error is not None:
                    member_info["error"] = read_error
                if is_bitfield:
                    member_info.update(bit_offset=bit_offset, bit_size=member.size)
                members.append(member_info)

            record = {"addr": addr_str, "struct": struct_name, "members": members}
            if unreadable:
                record["unreadable_members"] = unreadable
            results.append(record)
        except Exception as e:
            results.append(
                {
                    "addr": addr_str,
                    "struct": struct_name,
                    "members": None,
                    "error": str(e),
                }
            )

    return results


@tool
@idasync
def search_structs(
    filter: Annotated[
        str, "Case-insensitive substring to search for in structure names"
    ],
) -> list[dict]:
    """Find structures whose name contains a substring (case-insensitive).

    Returns name, size and field count. Use read_struct to see the fields or to
    overlay the struct on an address."""
    results = []
    limit = compat.get_ordinal_limit()

    for ordinal in range(1, limit):
        tif = ida_typeinf.tinfo_t()
        if tif.get_numbered_type(None, ordinal):
            type_name: str = tif.get_type_name()
            if type_name and filter.lower() in type_name.lower():
                if tif.is_udt():
                    udt_data = ida_typeinf.udt_type_data_t()
                    cardinality = 0
                    if tif.get_udt_details(udt_data):
                        cardinality = udt_data.size()

                    results.append(
                        {
                            "name": type_name,
                            "size": tif.get_size(),
                            "cardinality": cardinality,
                            "is_union": (
                                udt_data.is_union
                                if tif.get_udt_details(udt_data)
                                else False
                            ),
                            "ordinal": ordinal,
                        }
                    )

    return results


# ============================================================================
# Type Inference & Application
# ============================================================================


def _local_row(ea, var):
    row = {"local_id": local_id(ea, var), "name": var.name, "type": str(var.type()),
           "width": var.width, "location": ida_hexrays.print_vdloc(var.location, var.width),
           "argument": var.is_arg_var, "user_type": var.has_user_type}
    if var.is_split_var():
        row["split_at"] = hex(var.defea)
    return row


@tool
@idasync
def list_locals(
    addr: Annotated[str, "Function address"],
    offset: Annotated[int, "First variable index"] = 0,
    count: Annotated[int, "Maximum variables per page"] = 100,
) -> dict:
    """List locals and arguments from a fresh Hex-Rays decompilation.

    Pass local_id to set_type, split_stack_local or a local rename. A split lifetime includes split_at.
    """
    if offset < 0 or count < 1:
        return {"error": "Expected nonnegative offset and positive count"}
    cf = decompile_checked(parse_address(addr), fresh=True)
    cf.get_pseudocode()
    vars_ = cf.get_lvars()
    end = min(len(vars_), offset + count)
    rows = []
    for i in range(offset, end):
        var = vars_[i]
        rows.append(_local_row(cf.entry_ea, var))
    return {"addr": hex(cf.entry_ea), "total": len(vars_), "locals": rows,
            "next_offset": end if end < len(vars_) else None}


def _stack_use_page(cf, location, offset, limit):
    """Report the ctree's binding at each occurrence and its native control-flow context."""
    from bisect import bisect_right
    import ida_gdl

    h = ida_hexrays
    variables = {i: (local_id(cf.entry_ea, v), v.name) for i, v in enumerate(cf.get_lvars())
                 if v.location.compare(location) == 0}
    flow = ida_gdl.FlowChart(ida_funcs.get_func(cf.entry_ea), flags=ida_gdl.FC_PREDS)
    blocks = sorted(flow, key=lambda b: b.start_ea)
    starts = [b.start_ea for b in blocks]
    successors = {b.start_ea: [s.start_ea for s in b.succs()] for b in blocks}
    context = {}
    rows = []
    total = 0

    def block_context(ea):
        index = bisect_right(starts, ea) - 1
        if index < 0 or ea >= blocks[index].end_ea:
            return None
        block = blocks[index]
        start = block.start_ea
        if start not in context:
            pending = list(successors[start])
            visited = set()
            while pending and start not in visited:
                node = pending.pop()
                if node not in visited:
                    visited.add(node)
                    pending.extend(successors.get(node, ()))
            context[start] = {"start": hex(start), "predecessors": [hex(p.start_ea) for p in block.preds()],
                              "in_cycle": start in visited}
        return hex(start)

    class Uses(h.ctree_visitor_t):
        def visit_expr(self, e):
            nonlocal total
            if e.op != h.cot_var or e.v.idx not in variables:
                return 0
            total += 1
            if not offset < total <= offset + limit:
                return 0
            parents = [p for p in reversed(self.parents) if p is not None]
            owner = next((p for p in parents if p.is_expr()), None)
            addr = next((p.ea for p in [e, *parents] if p.ea != idaapi.BADADDR), None)
            local, name = variables[e.v.idx]
            role = "read"
            if owner:
                op = owner.cexpr
                if op.op == h.cot_ref:
                    role = "address"
                elif h.is_assignment(op.op) and op.x.index == e.index:
                    role = "write" if op.op == h.cot_asg else "read_write"
                elif op.op in (h.cot_preinc, h.cot_predec, h.cot_postinc, h.cot_postdec):
                    role = "read_write"
            row = {"local_id": local, "name": name, "access": role, "ea": hex(addr) if addr is not None else None,
                   "expression": ida_lines.tag_remove((owner.cexpr if owner else e).print1(cf))}
            if addr is not None:
                row["block"] = block_context(addr)
            rows.append(row)
            return 0

    Uses(h.CV_PARENTS).apply_to(cf.body, None)
    return {"uses": rows, "blocks": list(context.values()), "total": total,
            "next_offset": offset + limit if offset + limit < total else None}


def _assigned_stack_local(cf, site):
    """Match a whole stack slot, including its single offset-zero wrapper field."""
    matches = []
    variables = cf.get_lvars()
    for item in cf.treeitems:
        if item.ea != site or item.op != ida_hexrays.cot_asg:
            continue
        write = item.cexpr
        lhs = write.x
        while lhs.op == ida_hexrays.cot_memref and lhs.m == 0:
            lhs = lhs.x
        if lhs.op == ida_hexrays.cot_var:
            var = variables[lhs.v.idx]
            if var.is_stk_var() and var.width == write.x.type.get_size():
                matches.append((var, ida_lines.tag_remove(write.print1(cf))))
    if len(matches) != 1:
        raise IDAError("Expected one full-width assignment to a stack local at this instruction")
    return matches[0]


@tool
@idasync
def split_stack_local(
    addr: Annotated[str, "Function address"],
    local: Annotated[str, "Exact local_id from list_locals for the reused stack slot"],
    at: Annotated[str, "Instruction address of the full-width assignment starting the new lifetime"],
    preview: Annotated[bool, "Return the verified result and restore the original settings"] = False,
    use_offset: Annotated[int, "First ctree occurrence on each preview page"] = 0,
    use_limit: Annotated[int, "Occurrences per page with local identity and control flow (1..200)"] = 40,
) -> dict:
    """Split a reused stack local at an assignment in fresh Hex-Rays pseudocode.

    Returns the original and new local IDs and the assignment before and after the
    split. Use the IDs with set_type or rename. A repeated split is idempotent.
    Preview counts a direct return of the local as a read.
    An unconfirmed split and a preview restore all prior local settings.
    """
    if use_offset < 0 or not 1 <= use_limit <= 200:
        raise IDAError("Expected use_offset >= 0 and use_limit in 1..200")
    cf = decompile_checked(parse_address(addr), fresh=True)
    cf.get_pseudocode()
    ea, site = cf.entry_ea, parse_address(at)
    func = ida_funcs.get_func(ea)
    if not func or not ida_funcs.func_contains(func, site) or not ida_bytes.is_code(ida_bytes.get_flags(site)):
        raise IDAError("Expected an instruction head in the selected function")
    locations = {local_id(ea, v): v for v in cf.get_lvars()}
    var = locations.get(local)
    if var is None or not var.is_stk_var():
        raise IDAError("Select a current stack local_id from list_locals")
    assigned, before = _assigned_stack_local(cf, site)
    if assigned.location.compare(var.location) != 0:
        raise IDAError("The assignment writes a different stack local")
    usage = {"uses_before": _stack_use_page(cf, var.location, use_offset, use_limit)} if preview else {}
    if assigned.is_split_var() and assigned.defea == site:
        if preview:
            usage["uses_after"] = usage["uses_before"]
        return {"ok": True, "already_split": True, "at": hex(site),
                "original": _local_row(ea, var), "new": _local_row(ea, assigned),
                "assignment": before, **usage}
    if local_id(ea, assigned) != local or var.defea == site:
        raise IDAError("The assignment must start a new lifetime of the selected local")

    previous = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(previous, ea)
    entry = ida_hexrays.lvar_saved_info_t()
    entry.ll = ida_hexrays.lvar_locator_t(var.location, site)
    entry.set_split_lvar()
    keep = False
    try:
        if not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_SET_FLAGS, entry):
            raise IDAError("Hex-Rays rejected the split")
        ida_hexrays.mark_cfunc_dirty(ea)
        fresh = decompile_checked(ea, fresh=True)
        fresh.get_pseudocode()
        new, after = _assigned_stack_local(fresh, site)
        original = next((v for v in fresh.get_lvars() if local_id(ea, v) == local), None)
        if (original is None or not new.is_split_var() or new.defea != site
                or new.location.compare(entry.ll.location) != 0 or local_id(ea, new) in locations):
            raise IDAError("Fresh pseudocode did not confirm two distinct stack lifetimes")
        result = {"ok": True, "preview": preview, "at": hex(site), "before": before,
                  "assignment": after, "original": _local_row(ea, original), "new": _local_row(ea, new)}
        if preview:
            result.update(usage, uses_after=_stack_use_page(fresh, new.location, use_offset, use_limit))
        keep = not preview
        return result
    finally:
        if not keep:
            ida_hexrays.save_user_lvar_settings(ea, previous)
            ida_hexrays.mark_cfunc_dirty(ea)


def _set_local_type(ea, edit):
    cf = decompile_checked(ea, fresh=True)
    cf.get_pseudocode()
    key = edit.get("local_id")
    name = edit.get("variable")
    matches = [v for v in cf.get_lvars()
               if (key or name) and (not key or local_id(ea, v) == key)
               and (not name or v.name == name)]
    if len(matches) != 1:
        raise ValueError("Expected one current local; refresh list_locals and select its local_id")
    var = matches[0]
    name_before = var.name
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, edit["ty"]):
        tif = ida_typeinf.tinfo_t(edit["ty"], None, ida_typeinf.PT_SIL)
    if not var.accepts_type(tif):
        raise ValueError("Hex-Rays cannot apply the requested type to this local")
    saved = ida_hexrays.lvar_saved_info_t()
    saved.ll = ida_hexrays.lvar_locator_t(var.location, var.defea)
    saved.type = tif
    previous = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(previous, ea)
    if not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_TYPE, saved):
        raise ValueError("Could not save local type")
    try:
        if sum(s.ll.compare(saved.ll) == 0 for s in previous.lvvec) > 1:
            updated = ida_hexrays.lvar_uservec_t()
            ida_hexrays.restore_user_lvar_settings(updated, ea)
            for entry in updated.lvvec:
                if entry.ll.compare(saved.ll) == 0 and not entry.type.empty():
                    entry.type = tif
            ida_hexrays.save_user_lvar_settings(ea, updated)
        ida_hexrays.mark_cfunc_dirty(ea)
        fresh = decompile_checked(ea, fresh=True)
        fresh.get_pseudocode()
        current = [v for v in fresh.get_lvars() if v.defea == saved.ll.defea
                   and v.location.compare(saved.ll.location) == 0]
        if len(current) != 1 or not current[0].has_user_type or not current[0].type().equals_to(tif):
            observed = ", ".join(
                f"{v.name}: {v.type()} ({v.type().get_size()} bytes, user type={bool(v.has_user_type)})"
                for v in current
            ) or "no local at the saved location"
            raise ValueError(f"Fresh pseudocode did not confirm the requested local type for {name_before}. "
                             f"Requested {tif} ({tif.get_size()} bytes). Observed {observed}.")
        return {"edit": edit, "ok": True, "error": None, "type": str(current[0].type()),
                "local_id": local_id(ea, current[0]), "name_before": name_before,
                "name_after": current[0].name}
    except BaseException:
        ida_hexrays.save_user_lvar_settings(ea, previous)
        ida_hexrays.mark_cfunc_dirty(ea)
        raise


def _shared_call_site(func, jump):
    if (ida_ida.inf_get_procname() != "metapc" or jump.get_canon_mnem() != "jmp"
            or jump.ops[0].type != ida_ua.o_near):
        return None
    pc = jump.ops[0].addr
    insn = ida_ua.insn_t()
    while ida_funcs.func_contains(func, pc) and ida_bytes.is_code(ida_bytes.get_flags(pc)):
        size = ida_ua.decode_insn(insn, pc)
        if not size:
            return None
        if ida_idp.is_call_insn(insn):
            if insn.ops[0].type not in (ida_ua.o_near, ida_ua.o_mem):
                return None
            target = insn.ops[0].addr
            cf = decompile_checked(func.start_ea, fresh=True)
            cf.get_pseudocode()
            sites = {item.ea for item in cf.treeitems
                     if item.ea in (jump.ea, pc) and item.op == ida_hexrays.cot_call
                     and item.cexpr.x.op == ida_hexrays.cot_obj and item.cexpr.x.obj_ea == target}
            return pc if sites == {jump.ea, pc} else None
        if ida_idp.is_basic_block_end(insn, True):
            return None
        pc += size
    return None


def _callsite_edit(edit):
    if not edit.get("ty"):
        raise ValueError("kind=callsite requires ty with a function pointer typedef or declaration. "
                         "Use signature for function entry edits.")
    ea = parse_address(edit["addr"])
    func = ida_funcs.get_func(ea)
    insn = ida_ua.insn_t()
    if not (func and ida_bytes.is_code(ida_bytes.get_flags(ea))
            and ida_ua.decode_insn(insn, ea) and insn.ops[1].type == ida_ua.o_void):
        raise ValueError("Expected a single-operand call or indirect tail jump")
    if not ida_idp.is_call_insn(insn) and not (
        ida_idp.is_indirect_jump_insn(insn) and insn.get_canon_feature() & ida_idp.CF_STOP
        and not ida_nalt.get_switch_info(ea)
    ):
        site = _shared_call_site(func, insn)
        if site is not None:
            raise ValueError(f"Pseudocode call at {ea:#x} is rendered on a jump. "
                             f"Use the shared machine call at {site:#x}; its type applies to both paths.")
        raise ValueError("Expected a call or unconditional indirect tail jump")
    pointer = get_type_by_name(edit["ty"])
    if not pointer.is_funcptr():
        raise ValueError("Expected a function pointer type for the call operand")
    old = ida_typeinf.tinfo_t()
    previous = old if ida_nalt.get_op_tinfo(old, ea, 0) else None
    stack_delta = None
    if (ida_ida.inf_get_procname() == "metapc" and ida_ida.inf_is_32bit_exactly()
            and ida_idp.is_call_insn(insn)):
        # IDA records the change at the end of the instruction. A tail jump
        # has no returning call here and its successor can be unrelated code.
        stack_delta = ida_frame.get_sp_delta(func, ea + insn.size)
    return ea, func.start_ea, pointer, previous, stack_delta


def _discarded_scalar_return(cf, call, requested):
    # Hex-Rays can type a standalone call as void after discarding its result.
    # Compare the complete function signature again with only that field erased.
    effective = call.a.functype
    if not effective.get_rettype().is_void() or requested.is_user_cc():
        return False
    ret = requested.get_rettype()
    if not (ret.is_integral() or ret.is_enum() or ret.is_ptr()):
        return False
    parent = cf.body.find_parent_of(call)
    if parent is None or parent.op != ida_hexrays.cit_expr:
        return False
    details = ida_typeinf.func_type_data_t()
    if not requested.get_func_details(details):
        return False
    details.rettype = ida_typeinf.tinfo_t(ida_typeinf.BTF_VOID)
    discarded = ida_typeinf.tinfo_t()
    return discarded.create_func(details) and discarded.equals_to(effective)


def _set_callsite_group(edits):
    if not edits or any(e.get("kind") != "callsite" for e in edits):
        raise ValueError("An atomic call-site group requires only kind=callsite edits")
    specs = [_callsite_edit(e) for e in edits]
    if len({s[0] for s in specs}) != len(specs):
        raise ValueError("Duplicate call site in group")
    previews = {bool(e.get("preview")) for e in edits}
    if len(previews) != 1:
        raise ValueError("Set the same preview value on every call-site edit")
    changed = []
    verified = False
    try:
        for ea, entry, pointer, previous, _ in specs:
            if not ida_nalt.set_op_tinfo(ea, 0, pointer):
                raise ValueError(f"IDA rejected the operand type at {ea:#x}")
            changed.append((ea, entry, previous))
        trees = {}
        results = []
        for edit, (ea, entry, pointer, _, stack_delta) in zip(edits, specs):
            if entry not in trees:
                ida_hexrays.mark_cfunc_dirty(entry)
                cf = decompile_checked(entry, fresh=True)
                cf.get_pseudocode()
                trees[entry] = cf
            cf = trees[entry]
            calls = [item.cexpr for item in cf.treeitems
                     if item.ea == ea and item.op == ida_hexrays.cot_call]
            # A direct callee expression can retain the shared entry prototype.
            # The argument list carries the signature used at this call site.
            stored = ida_typeinf.tinfo_t()
            saved = ida_nalt.get_op_tinfo(stored, ea, 0)
            requested = pointer.get_pointed_object()
            exact = len(calls) == 1 and calls[0].a.functype.equals_to(requested)
            discarded = len(calls) == 1 and not exact and _discarded_scalar_return(cf, calls[0], requested)
            if not saved or not stored.equals_to(pointer) or not (exact or discarded):
                details = [f"Requested {requested}"]
                if not saved or not stored.equals_to(pointer):
                    details.append(f"Stored {stored}" if saved else "No stored operand type")
                if len(calls) == 1:
                    details.append(f"Effective {calls[0].a.functype}")
                else:
                    details.append(f"Found {len(calls)} matching ctree calls")
                raise ValueError(
                    f"Fresh pseudocode did not confirm the requested call operand type at {ea:#x}. "
                    + ". ".join(details)
                )
            results.append({"edit": edit, "ok": True, "addr": hex(ea), "type": str(pointer),
                            "applied": not edit.get("preview"), "argument_count": calls[0].a.size(),
                            "expression": calls[0].dstr()})
            for index, argument in enumerate(calls[0].a):
                if index >= requested.get_nargs():
                    break
                parameter = requested.get_nth_arg(index)
                if parameter.equals_to(argument.type):
                    continue
                if parameter.is_enum():
                    key = "enum_argument_mismatches"
                elif parameter.is_ptr():
                    key = "pointer_argument_mismatches"
                else:
                    continue
                results[-1].setdefault(key, []).append({
                    "index": index, "parameter_type": str(parameter), "expression_type": str(argument.type)
                })
            if discarded:
                results[-1]["discarded_return_type"] = str(requested.get_rettype())
            if edit.get("preview") and stack_delta is not None:
                results[-1]["ida_sp_delta"] = stack_delta
        verified = not previews.pop()
        return results
    except Exception as exc:
        results = []
        for edit, (ea, _, _, _, stack_delta) in zip(edits, specs):
            row = {"edit": edit, "addr": hex(ea), "ok": False, "applied": False, "error": str(exc)}
            if stack_delta is not None:
                row["ida_sp_delta"] = stack_delta
            results.append(row)
        return results
    finally:
        if not verified:
            for ea, entry, previous in reversed(changed):
                if previous is None:
                    ida_nalt.del_op_tinfo(ea, 0)
                else:
                    ida_nalt.set_op_tinfo(ea, 0, previous)
                ida_hexrays.mark_cfunc_dirty(entry)


def _union_accesses(cf, ea):
    lines = cf.get_pseudocode()
    accesses = []
    member_indices = []

    class InstructionMembers(ida_hexrays.ctree_visitor_t):
        def visit_expr(self, expr):
            if expr.op in (ida_hexrays.cot_memptr, ida_hexrays.cot_memref):
                owner_ea = expr.ea
                if owner_ea == idaapi.BADADDR:
                    # A global union store can put the address on the assignment.
                    for parent in reversed(self.parents):
                        if parent.ea != idaapi.BADADDR:
                            owner_ea = parent.ea
                            break
                if owner_ea == ea:
                    member_indices.append(expr.index)
            return 0

    InstructionMembers(ida_hexrays.CV_PARENTS).apply_to(cf.body, None)
    for index in member_indices:
        item = cf.treeitems[index]
        expr = item.cexpr
        node = expr
        indices = []
        ancestors = []
        union = None
        while node.op in (ida_hexrays.cot_memptr, ida_hexrays.cot_memref):
            base = node.x.type
            if node.op == ida_hexrays.cot_memptr:
                base = base.get_pointed_object()
            if base.is_union():
                indices.append(node.m)
                if union is None:
                    if node.index != item.index:
                        break
                    union = base
            ancestors.append(node.index)
            node = node.x
        if union is None:
            continue
        coords = cf.find_item_coords(item)
        if not coords or not 0 <= coords[1] < len(lines):
            continue
        row = coords[1]
        members = list(union.iter_udt())
        if not 0 <= expr.m < len(members):
            continue
        line = ida_lines.tag_remove(lines[row].line)
        key = (str(union), expr.x.dstr(), tuple(reversed(indices[1:])))
        signature = repr((cf.entry_ea, ea, item.index, key, expr.m, line,
                          [(m.name, str(m.type)) for m in members]))
        token = hashlib.sha256(signature.encode("utf-8")).hexdigest()[:24]
        public = {"expression_id": token, "expression": expr.dstr(), "line": line,
                  "line_number": row + 1, "union": str(union), "selected": expr.m,
                  "members": [{"index": j, "name": m.name, "type": str(m.type)}
                              for j, m in enumerate(members)]}
        accesses.append((public, key, indices[::-1], ancestors))
    return accesses


@tool
@idasync
def union_selection(
    addr: Annotated[str, "Exact instruction address of a union member expression"],
    expression_id: Annotated[str, "Current expression ID from inspection; required to apply"] = "",
    member_index: Annotated[int, "Member index from inspection; omit to list expressions"] = -1,
) -> dict:
    """Inspect union accesses at an instruction or select a member for one expression.
    For a member without its own address, use its nearest addressed ancestor.
    Inspection and verification use fresh pseudocode so recent field type changes are visible.
    Returns the verified pseudocode line. Conflicting address-wide choices are rolled back."""
    ea = parse_address(addr)
    cf = decompile_checked(ea, fresh=True)
    entry = cf.entry_ea
    accesses = _union_accesses(cf, ea)
    if member_index == -1 and not expression_id:
        return {"addr": hex(ea), "expressions": [a[0] for a in accesses]}
    selected = [a for a in accesses if a[0]["expression_id"] == expression_id]
    if len(selected) != 1:
        return {"error": "Select a current expression_id from this instruction"}
    info, key, path, ancestors = selected[0]
    if not 0 <= member_index < len(info["members"]):
        return {"error": "Invalid member_index"}
    if info["selected"] == member_index:
        return {"changed": False, "line": info["line"]}
    neighbors = [(k, row["selected"]) for row, k, _, chain in accesses
                 if ancestors[0] not in chain and chain[0] not in ancestors]
    occurrence = [a[0]["expression_id"] for a in accesses if a[1] == key].index(expression_id)
    previous = ida_pro.intvec_t()
    had_selection = cf.get_user_union_selection(ea, previous)
    choice = ida_pro.intvec_t()
    for index in path[:-1] + [member_index]:
        choice.push_back(index)
    verified = False
    try:
        cf.set_user_union_selection(ea, choice)
        cf.save_user_unions()
        ida_hexrays.mark_cfunc_dirty(entry)
        fresh = decompile_checked(entry, fresh=True)
        current = _union_accesses(fresh, ea)
        matching = [a for a in current if a[1] == key]
        if occurrence < len(matching):
            actual, _, _, chain = matching[occurrence]
            remaining = [(k, row["selected"]) for row, k, _, other in current
                         if chain[0] not in other and other[0] not in chain]
            if actual["selected"] == member_index and remaining == neighbors:
                verified = True
                return {"changed": True, "line": actual["line"], "line_number": actual["line_number"],
                        "member": actual["members"][member_index]}
    finally:
        if not verified:
            if had_selection:
                cf.set_user_union_selection(ea, previous)
            else:
                unions = cf.user_unions
                it = ida_hexrays.user_unions_find(unions, ea)
                end = ida_hexrays.user_unions_end(unions)
                if it != end:
                    ida_hexrays.user_unions_erase(unions, it)
            cf.save_user_unions()
            ida_hexrays.mark_cfunc_dirty(entry)
    return {"error": "Hex-Rays could not isolate the requested selection"}


def _member_layout(tif):
    return {m.name: (m.offset, m.size, str(m.type)) for m in tif.iter_udt()}


def _set_field_type(edit):
    owner = ida_typeinf.tinfo_t()
    name = edit["struct"]
    field = edit["field"]
    if not owner.get_named_type(None, name) or not owner.is_udt():
        raise ValueError(f"Unknown structure or union: {name}")
    index, member = owner.get_udm(field)
    if index < 0:
        raise ValueError(f"Unknown field: {field}")
    if str(member.type) != edit["expected_type"]:
        raise ValueError(f"Expected type is stale; current type is {member.type}")
    new_type = ida_typeinf.tinfo_t()
    if not new_type.get_named_type(None, edit["ty"]):
        new_type = ida_typeinf.tinfo_t(edit["ty"], None, ida_typeinf.PT_SIL)
    old_bits = member.size
    new_bits = new_type.get_size() * 8
    before = _member_layout(owner)
    details = ida_typeinf.udt_type_data_t()
    trial = ida_typeinf.tinfo_t()
    if not owner.get_udt_details(details) or not trial.create_udt(details, owner.get_realtype()):
        raise ValueError("Could not detach the layout for preview")
    if trial.get_size() != owner.get_size() or _member_layout(trial) != before:
        raise ValueError("Cannot reproduce the original layout for preview")
    flags = ida_typeinf.ETF_NO_ARRAY
    if old_bits == new_bits:
        flags |= ida_typeinf.ETF_NO_LAYOUT
    rc = trial.set_udm_type(index, new_type, flags)
    if rc != ida_typeinf.TERR_OK:
        return {"edit": edit, "ok": False, "applied": False, "old_bits": old_bits,
                "requested_bits": new_bits, "error": f"IDA rejected this member layout ({rc})"}
    after = _member_layout(trial)
    resized = owner.get_size() != trial.get_size() or any(
        before[k][:2] != after[k][:2] for k in before)
    changes = {k: {"before": before[k], "after": after[k]} for k in before if before[k] != after[k]}
    result = {"edit": edit, "applied": False, "changes": changes,
              "old_bytes": owner.get_size(), "new_bytes": trial.get_size()}
    if edit.get("preview"):
        return dict(result, ok=True)
    if resized and not edit.get("allow_resize"):
        return dict(result, ok=False, error="Layout would change; inspect preview and set allow_resize")
    rc = owner.set_udm_type(index, new_type, flags)
    if rc != ida_typeinf.TERR_OK:
        raise ValueError(f"Could not apply field type: {rc}")
    actual = ida_typeinf.tinfo_t()
    verified = (actual.get_named_type(None, name) and actual.get_size() == trial.get_size()
                and _member_layout(actual) == after)
    return dict(result, applied=True, ok=verified,
                error=None if verified else "Saved layout differs from preview; inspect the current type")


def _apply_global_tinfo(ea, tif):
    """Keep the original data items when their outbound references carry program evidence."""
    reference_slot = None
    if tif.is_udt() or tif.is_array():
        size = tif.get_size()
        seg = idaapi.getseg(ea)
        if not seg or not 0 < size <= seg.end_ea - ea:
            raise ValueError("The proposed aggregate has no fixed size within this segment")
        for slot in idautils.Heads(ea, ea + size):
            if any(idaapi.getseg(target) for target in idautils.DataRefsFrom(slot)):
                # apply_tinfo may replace all original items with a single struct.
                # IDA then drops offset references, including those from slot zero.
                reference_slot = slot
                break
    if reference_slot is None:
        applied = ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE)
    else:
        applied = ida_nalt.set_tinfo(ea, tif)
    if applied:
        # A cached reader may use a former interior item or an alias without
        # a direct xref to the new global. Rebuild such ctrees on next use.
        _invalidate_type_users()
    return applied, reference_slot


def _global_resize_preview(ea, tif, offset):
    """Describe the metadata in the old and proposed extents without applying a type."""

    size = tif.get_size()
    physical = ida_bytes.get_item_size(ea)
    seg = idaapi.getseg(ea)
    if not 0 < size <= seg.end_ea - ea:
        raise ValueError("The proposed type has no fixed size within this segment")
    declared = ida_typeinf.tinfo_t()
    has_type = ida_nalt.get_tinfo(declared, ea)
    extent = max(size, physical)
    if not 0 <= offset < extent:
        raise ValueError("Preview offset must be within the affected range")
    stop = min(offset + 1024, extent)
    items = []
    for pos in range(ea + offset, ea + stop):
        flags = ida_bytes.get_flags(pos)
        head = ida_bytes.get_item_head(pos)
        label = idc.get_name(pos)
        comments = [s for repeat in (False, True) if (s := ida_bytes.get_cmt(pos, repeat))]
        incoming = [{"from": hex(x.frm), "type": x.type} for x in idautils.XrefsTo(pos)]
        outgoing = [{"to": hex(x.to), "type": x.type} for x in idautils.XrefsFrom(pos)]
        if not (ida_bytes.is_head(flags) or label or comments or incoming or outgoing):
            continue
        row = {"addr": hex(pos), "item_head": hex(head), "item_size": ida_bytes.get_item_size(head)}
        if label:
            row["name"] = label
        if comments:
            row["comments"] = comments
        if incoming:
            row["incoming"] = incoming
        if outgoing:
            row["outgoing"] = outgoing
        if ea < pos < ea + size:
            row["proposed_item_head"] = hex(ea)
            if outgoing and pos == head:
                row["outgoing_owner_after_merge"] = hex(ea)
        items.append(row)
    return {"ok": True, "applied": False, "addr": hex(ea), "physical_size": physical,
            "declared_size": declared.get_size() if has_type else None, "requested_size": size,
            "items": items, "next_offset": stop if stop < extent else None}


def _function_signature(signature):
    try:
        return ida_typeinf.tinfo_t(signature, None, ida_typeinf.PT_SIL)
    except ValueError:
        # IDA prints function types without their declarator name. For a
        # function returning a callback the name belongs inside parentheses.
        signature = signature.strip().removesuffix(";").rstrip()
        original = "".join(signature.split())
        for match in re.finditer(r"\(", signature):
            pos = match.start()
            decl = signature[:pos] + " mcp_function" + signature[pos:] + ";"
            candidate = ida_typeinf.tinfo_t()
            ida_typeinf.parse_decl(candidate, None, decl, ida_typeinf.PT_SIL)
            if candidate.is_func() and "".join(str(candidate).split()) == original:
                return candidate
        raise


@tool
@idasync
def set_type(edits: list[TypeEdit] | TypeEdit,
             atomic_calls: Annotated[bool, "Apply all call-site types before verifying any caller; roll back the entire group on failure"] = False) -> list[dict]:
    """Apply function, global, local, stack or named field types. Field edits require expected_type.

    Global edits require a data item start or an undefined data address. They
    reject external function entries. Applying a global type invalidates this database's cached pseudocode so subsequent decompilations use the new declaration. Aggregate declarations preserve physical items with outgoing references to mapped addresses. preserved_reference_at identifies the first such item. Multidimensional arrays retain their declared dimensions. Results include the address and name.
    When both addr and name are supplied, both must resolve to the same global.
    A function signature can also annotate a named, unbacked address in a code
    or external segment when the implementation lives in a different module.
    Function edits accept named C declarations and prototypes from export_funcs.
    For kind=callsite, pass the exact direct or indirect call address (including a terminal indirect jump represented as a call by Hex-Rays) and a function pointer
    type in ty. For a pseudocode call rendered on a direct jump, a confirmed shared machine call address is reported in the error. The result includes the verified expression and argument count. For enum and pointer parameters, enum_argument_mismatches and pointer_argument_mismatches list the zero-based index, verified parameter type and rendered expression type when they differ. discarded_return_type identifies a stored scalar return that Hex-Rays displays as void at a standalone call. On 32-bit x86, previews and failures during application or verification report ida_sp_delta for each call instruction, in bytes as recorded by IDA before the edit."""

    def parse_addr_type(s: str) -> dict:
        # Support "addr:typename" format (auto-detects kind)
        if ":" in s:
            parts = s.split(":", 1)
            return {"addr": parts[0].strip(), "ty": parts[1].strip()}
        # Just typename without address (invalid)
        return {"ty": s.strip()}

    edits = normalize_dict_list(edits, parse_addr_type)
    if atomic_calls:
        try:
            return _set_callsite_group(edits)
        except Exception as exc:
            return [{"edit": edit, "ok": False, "applied": False, "error": str(exc)} for edit in edits]
    results = []

    for edit in edits:
        try:
            # Auto-detect kind if not provided
            kind = edit.get("kind")
            if not kind:
                if "signature" in edit:
                    kind = "function"
                elif "field" in edit:
                    kind = "field"
                elif "variable" in edit or "local_id" in edit:
                    kind = "local"
                elif "addr" in edit:
                    # Check if address points to a function
                    try:
                        addr = parse_address(edit["addr"])
                        func = idaapi.get_func(addr)
                        if func and "name" in edit and "ty" in edit:
                            kind = "stack"
                        else:
                            kind = "global"
                    except Exception:
                        kind = "global"
                else:
                    kind = "global"

            if kind == "field":
                results.append(_set_field_type(edit))
            elif kind == "callsite":
                results.extend(_set_callsite_group([edit]))
            elif kind == "function":
                ea = parse_address(edit["addr"])
                func = idaapi.get_func(ea)
                tif = _function_signature(edit["signature"])
                if not tif.is_func():
                    results.append({"edit": edit, "error": "Not a function type"})
                    continue

                if not func:
                    seg = idaapi.getseg(ea)
                    existing = ida_typeinf.tinfo_t()
                    if not (seg and seg.type in (idaapi.SEG_CODE, idaapi.SEG_XTRN)
                            and idc.get_name(ea) and not ida_bytes.is_loaded(ea)
                            and ida_bytes.is_unknown(ida_bytes.get_flags(ea))
                            and not (ida_nalt.get_tinfo(existing, ea) and not existing.is_func())):
                        results.append({"edit": edit, "error": "Function not found"})
                        continue
                    # apply_tinfo also tries to create an instruction at this address.
                    # Store the external declaration without creating bytes or a function.
                    if not ida_nalt.set_tinfo(ea, tif):
                        raise ValueError("IDA rejected the external function signature")
                    ida_nalt.set_userti(ea)
                    results.append({"edit": edit, "addr": hex(ea), "external": True, "ok": True})
                    continue

                previous = ida_typeinf.tinfo_t()
                old_args = ida_typeinf.func_type_data_t()
                new_args = ida_typeinf.func_type_data_t()
                removing_noret = (
                    ida_nalt.get_tinfo(previous, func.start_ea)
                    and previous.get_func_details(old_args) and old_args.is_noret()
                    and tif.get_func_details(new_args) and not new_args.is_noret()
                )
                success = ida_typeinf.apply_tinfo(func.start_ea, tif, ida_typeinf.TINFO_DEFINITE)
                if success and removing_noret:
                    current = ida_funcs.get_func(func.start_ea)
                    if current.flags & ida_funcs.FUNC_NORET:
                        current.flags &= ~ida_funcs.FUNC_NORET
                        if not ida_funcs.update_func(current):
                            raise ValueError("Prototype saved, but IDA retained the noreturn function flag")
                    ida_auto.reanalyze_callers(current.start_ea, False)
                    ida_hexrays.mark_cfunc_dirty(current.start_ea)
                results.append(
                    {
                        "edit": edit,
                        "ok": success,
                        "error": None if success else "Failed to apply type",
                    }
                )

            elif kind == "global":
                name = edit.get("name")
                named_ea = idaapi.get_name_ea(idaapi.BADADDR, name) if name else idaapi.BADADDR
                ea = parse_address(edit["addr"]) if edit.get("addr") else named_ea
                if ea == idaapi.BADADDR or (name and named_ea == idaapi.BADADDR):
                    raise ValueError(f"Global not found: {name!r}")
                if named_ea != idaapi.BADADDR and named_ea != ea:
                    raise ValueError(f"Global {name!r} is at {named_ea:#x}, not {ea:#x}")
                if not idaapi.getseg(ea) or ida_bytes.is_code(ida_bytes.get_flags(ea)):
                    raise ValueError(f"Expected a mapped data address at {ea:#x}")
                head = ida_bytes.get_item_head(ea)
                if head != ea:
                    raise ValueError(f"{ea:#x} is inside the item starting at {head:#x}")
                current_type = ida_typeinf.tinfo_t()
                if ida_nalt.get_tinfo(current_type, ea) and current_type.is_func():
                    raise ValueError(f"{ea:#x} has a function declaration; use kind=function")

                tif = get_type_by_name(edit["ty"])
                if edit.get("preview"):
                    results.append(_global_resize_preview(ea, tif, edit.get("offset", 0)))
                    continue
                applied, reference_slot = _apply_global_tinfo(ea, tif)
                saved_type = ida_typeinf.tinfo_t()
                has_type = ida_nalt.get_tinfo(saved_type, ea)
                physical = ida_bytes.get_item_size(ea)
                # apply_tinfo can create the correct data item but store a flat
                # array. Preserve the requested dimensions on that same item.
                if (applied and has_type and saved_type != tif and tif.is_array()
                        and tif.get_array_element().is_array() and saved_type.is_array()
                        and physical == tif.get_size() == saved_type.get_size()
                        and tif.get_final_element() == saved_type.get_final_element()):
                    ida_nalt.set_tinfo(ea, tif)
                    has_type = ida_nalt.get_tinfo(saved_type, ea)
                verified = applied and has_type and saved_type == tif
                size = saved_type.get_size() if has_type else None
                result = {
                    "edit": edit,
                    "addr": hex(ea),
                    "name": idc.get_name(ea),
                    "declared_size": size,
                    "physical_size": physical,
                    "ok": verified,
                    "error": None if verified else "Could not verify the requested global type",
                }
                if verified and reference_slot is not None:
                    result["preserved_reference_at"] = hex(reference_slot)
                    if size != physical:
                        result["warning"] = "The aggregate declaration spans existing data items. Their outgoing references retain their original source addresses."
                elif verified and size != physical:
                    result["warning"] = (
                        "The declaration was saved, but its size differs from the IDA data item. "
                        "Inspect the item and its references with preview=true."
                    )
                results.append(result)

            elif kind == "local":
                func = idaapi.get_func(parse_address(edit["addr"]))
                if not func:
                    results.append({"edit": edit, "error": "Function not found"})
                    continue

                results.append(_set_local_type(func.start_ea, edit))

            elif kind == "stack":
                func = idaapi.get_func(parse_address(edit["addr"]))
                if not func:
                    results.append({"edit": edit, "error": "No function found"})
                    continue

                frame_tif = ida_typeinf.tinfo_t()
                if not ida_frame.get_func_frame(frame_tif, func):
                    results.append({"edit": edit, "error": "No frame"})
                    continue

                idx, udm = compat.tinfo_get_udm(frame_tif, edit["name"])
                if not udm:
                    results.append({"edit": edit, "error": f"{edit['name']} not found"})
                    continue

                tid = frame_tif.get_udm_tid(idx)
                udm = ida_typeinf.udm_t()
                frame_tif.get_udm_by_tid(udm, tid)
                offset = udm.offset // 8

                tif = get_type_by_name(edit["ty"])
                success = ida_frame.set_frame_member_type(func, offset, tif)
                results.append(
                    {
                        "edit": edit,
                        "ok": success,
                        "error": None if success else "Failed to set type",
                    }
                )

            else:
                results.append({"edit": edit, "error": f"Unknown kind: {kind}"})

        except Exception as e:
            results.append({"edit": edit, "error": str(e)})

    return results


def _infer_type_at(ea):
    unknown = (None, None, "none")
    if not idaapi.getseg(ea) or ida_bytes.get_item_head(ea) != ea:
        return unknown

    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, ea):
        confidence = "high" if ida_nalt.is_userti(ea) else "medium"
        return str(tif), "existing", confidence

    flags = ida_bytes.get_flags(ea)
    data = ida_bytes.is_data(flags) and not ida_bytes.is_align(flags)
    func = ida_funcs.get_func(ea)
    if not data and not (func and func.start_ea == ea):
        return unknown

    evidence = compat.guess_tinfo_source(tif, ea)
    if evidence:
        method, confidence = evidence
        return str(tif), method, confidence

    if data:
        size = ida_bytes.get_item_size(ea)
        if size > 0:
            widths = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}
            return widths.get(size, f"uint8_t[{size}]"), "size_based", "low"
    return unknown


@tool
@idasync
def infer_types(
    addrs: Annotated[list[str] | str, "Addresses to infer types for"],
) -> list[dict]:
    """Read the stored type or infer one at an exact function or data start.

    Reports the source as existing, ida, hexrays or size_based. Explicit IDB
    declarations have high confidence. Only defined data items can use their
    size as a fallback. Unmapped addresses, item interiors and untyped
    instructions within a function return a null type with confidence none."""
    results = []
    for addr in normalize_list_input(addrs):
        row = {"addr": addr}
        try:
            inferred_type, method, confidence = _infer_type_at(parse_address(addr))
        except Exception as exc:
            inferred_type, method, confidence = None, None, "none"
            row["error"] = str(exc)
        row.update(inferred_type=inferred_type, method=method, confidence=confidence)
        results.append(row)
    return results


# ============================================================================
# Enum Upsert — idempotent enum creation/update
# ============================================================================


def _parse_enum_value(raw) -> int:
    """Parse an enum member value from int, str ('0x...', decimal), or None."""
    if raw is None:
        raise ValueError("Enum member value is required")
    if isinstance(raw, int):
        return raw
    s = str(raw).strip()
    if s.startswith("0x") or s.startswith("0X"):
        return int(s, 16)
    return int(s)


@tool
@idasync
def enum_upsert(
    queries: Annotated[list[dict] | dict,
        "Enum upsert: name, members [{name, value}], bitfield (optional bool)"],
) -> list[dict]:
    """Create or extend local enums in an idempotent way. Creates the enum if
    it doesn't exist, then upserts each member: skips if name+value already match,
    reports conflict if name or value collides with a different entry. Never
    destructively replaces existing members. A signed value and its bit pattern
    at the enum's width identify the same member."""
    queries = normalize_dict_list(queries)
    results = []

    for query in queries:
        enum_name = str(query.get("name", "") or "").strip()
        members = normalize_dict_list(query.get("members"))
        bitfield = bool(query.get("bitfield", False))

        if not enum_name:
            results.append({"name": enum_name, "error": "Enum name is required"})
            continue
        if not members or members == [{}]:
            results.append({"name": enum_name, "error": "At least one member is required"})
            continue

        try:
            enum_id = idc.get_enum(enum_name)
            created = enum_id == idc.BADADDR
            if created:
                enum_id = idc.add_enum(idc.BADADDR, enum_name, 0)
                if enum_id == idc.BADADDR:
                    results.append({"name": enum_name, "error": f"Failed to create enum: {enum_name}"})
                    continue

            if bool(idc.is_bf(enum_id)) != bitfield and not created:
                results.append({"name": enum_name, "enum_id": hex(enum_id),
                                "error": f"Enum bitfield mismatch for {enum_name}"})
                continue
            if created and bitfield:
                idc.set_enum_bf(enum_id, True)

            member_results = []
            created_count = skipped_count = conflict_count = 0

            for member in members:
                member_name = str(member.get("name", "") or "").strip()
                if not member_name:
                    member_results.append({"name": "", "error": "Member name is required"})
                    conflict_count += 1
                    continue
                try:
                    value = _parse_enum_value(member.get("value"))
                    enum_type = ida_typeinf.tinfo_t()
                    if not enum_type.get_type_by_tid(enum_id):
                        raise ValueError(f"Could not read enum {enum_name}")
                except Exception as exc:
                    member_results.append({"name": member_name, "error": str(exc)})
                    conflict_count += 1
                    continue

                existing_mid = idc.get_enum_member_by_name(member_name)
                if existing_mid != idc.BADADDR:
                    existing_enum = idc.get_enum_member_enum(existing_mid)
                    existing_value = idc.get_enum_member_value(existing_mid)
                    comparable_value = value
                    mask = enum_type.calc_enum_mask()
                    if -((mask + 1) // 2) <= value < 0:
                        comparable_value = value & mask
                    if existing_enum == enum_id and existing_value == comparable_value:
                        member_results.append({"name": member_name, "value": value, "skipped": True})
                        skipped_count += 1
                        continue
                    member_results.append({
                        "name": member_name, "value": value,
                        "error": f"Name conflict: {member_name} exists with value {existing_value}",
                    })
                    conflict_count += 1
                    continue

                existing_const = idc.get_enum_member(enum_id, value, 0, -1)
                if existing_const != -1:
                    existing_name = idc.get_enum_member_name(existing_const) or ""
                    if existing_name == member_name:
                        member_results.append({"name": member_name, "value": value, "skipped": True})
                        skipped_count += 1
                        continue
                    member_results.append({
                        "name": member_name, "value": value,
                        "error": f"Value conflict: {value} belongs to {existing_name}",
                    })
                    conflict_count += 1
                    continue

                try:
                    signed = enum_type.is_signed()
                    enum_type.add_edm(member_name, value)
                    if enum_type.is_signed() != signed:
                        sign = ida_typeinf.type_signed if signed else ida_typeinf.type_unsigned
                        if enum_type.set_enum_sign(sign) != ida_typeinf.TERR_OK:
                            enum_type.del_edm(member_name)
                            raise ValueError(f"Could not preserve signedness of {enum_name}")
                except (ValueError, OverflowError, TypeError) as exc:
                    member_results.append({"name": member_name, "value": value, "error": str(exc)})
                    conflict_count += 1
                    continue
                member_results.append({"name": member_name, "value": value, "created": True})
                created_count += 1

            result_dict: dict = {
                "name": enum_name, "enum_id": hex(enum_id), "created": created,
                "bitfield": bitfield, "members": member_results,
                "summary": {"created": created_count, "skipped": skipped_count, "conflicts": conflict_count},
            }
            if conflict_count > 0:
                result_dict["error"] = f"{conflict_count} member conflict(s)"
            results.append(result_dict)
        except Exception as exc:
            results.append({"name": enum_name, "error": str(exc)})

    return results
