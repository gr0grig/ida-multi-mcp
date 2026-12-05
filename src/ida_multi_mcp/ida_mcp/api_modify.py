import json
from typing import TypedDict

import idaapi
import idautils
import idc
import ida_bytes
import ida_frame
import ida_lines
import ida_funcs
import ida_hexrays
import ida_nalt
import ida_netnode
import ida_typeinf
import ida_ua

from . import compat

from .rpc import tool
from .sync import idasync, IDAError
from .api_core import invalidate_funcs_cache, invalidate_globals_cache
from .utils import (
    parse_address,
    decompile_checked,
    has_subscript_in_name,
    local_id,
    refresh_decompiler_ctext,
    CommentOp,
    CommentAppendOp,
    AsmPatchOp,
    DefineOp,
    UndefineOp,
    FunctionRename,
    GlobalRename,
    LocalRename,
    StackRename,
    RenameBatch,
)


class SetCommentResult(TypedDict, total=False):
    addr: str
    ok: bool
    disassembly: bool
    decompiler: bool
    decompiler_addr: str
    placement: dict
    error: str


class AppendCommentResult(TypedDict, total=False):
    addr: str
    scope: str
    appended: bool
    skipped: bool
    error: str


class DefineResult(TypedDict, total=False):
    addr: str
    ea: str
    start: str
    end: str
    size: int
    length: int
    error: str


# ============================================================================
# Modification Operations
# ============================================================================


_MAX_BATCH_SIZE = 500


def _set_symbol_name(ea: int, name: str) -> str | None:
    if idaapi.set_name(ea, name, idaapi.SN_CHECK | idaapi.SN_NOWARN):
        return None
    suggestion = idaapi.validate_name(name, idaapi.VNT_IDENT) if name else None
    if suggestion and suggestion != name:
        return f"Invalid IDA name {name!r}. Suggested spelling: {suggestion!r}"
    return f"IDA rejected name {name!r} at {ea:#x}"


def _comment_placement(lines, comment):
    needle = next((part.strip() for part in comment.splitlines() if part.strip()), "")
    matches = []
    total = 0
    if needle:
        for i, plain in enumerate(lines, start=1):
            if needle not in plain.partition("//")[2]:
                continue
            total += 1
            if len(matches) < 3:
                matches.append({"line": i, "text": plain[:240]})
    return {"matching_lines": total, "examples": matches}


def _render_tree_notes(notes):
    return "\n".join(notes[offset] for offset in sorted(notes))


def _set_tree_comment(cfunc, ea, source, old_disasm, comment):
    tl = ida_hexrays.treeloc_t()
    tl.ea = ea
    cfunc.get_pseudocode()
    existing = {key.itp: (value.c_str(), value.used)
                for key, value in cfunc.user_cmts.items() if key.ea == ea} if cfunc.user_cmts else {}
    # One instruction can disappear into a statement shared with other instructions.
    # Store source offsets only for shared/redirected mirrors. Relative keys survive a rebase.
    key = f"$ ida_multi_mcp.comment.{cfunc.entry_ea - ida_nalt.get_imagebase():x}.{ea - cfunc.entry_ea:x}"
    node = ida_netnode.netnode(key)
    blob = node.getblob(0, "C")
    owner_itp, tracked = json.loads(blob) if blob else (None, [])
    slots = list(range(idaapi.ITP_SEMI, idaapi.ITP_COLON))
    if owner_itp in slots:
        slots.remove(owner_itp)
        slots.insert(0, owner_itp)
    offset = source - ea
    for itp in slots:
        tl.itp = itp
        previous, used = existing.get(itp, ("", False))
        if previous and not used:
            continue
        if not comment and not previous:
            continue
        notes = dict(tracked) if itp == owner_itp else {}
        if _render_tree_notes(notes) != previous:
            # Preserve native edits as a statement comment. A matching disassembly
            # note can also be the only mirror saved by an older plugin version.
            legacy = old_disasm == previous and ida_bytes.get_cmt(ea, False) != previous
            notes = {offset if not blob and legacy else 0: previous} if previous else {}
        if comment:
            notes[offset] = comment
        elif offset in notes:
            del notes[offset]
        else:
            continue
        rendered = _render_tree_notes(notes)
        saved = False
        native_saved = False
        try:
            cfunc.set_user_cmt(tl, rendered)
            cfunc.refresh_func_ctext()
            cfunc.get_pseudocode()
            if not rendered or cfunc.user_cmts.at(tl).used:
                cfunc.save_user_cmts()
                native_saved = True
                if any(delta != 0 for delta in notes):
                    node = ida_netnode.netnode(key, 0, True)
                    payload = json.dumps([itp, list(notes.items())], ensure_ascii=False).encode("utf-8")
                    if not node.setblob(payload, 0, "C"):
                        raise IDAError("Could not save pseudocode comment source addresses")
                elif blob and itp == owner_itp:
                    node.kill()
                saved = True
                return True
        finally:
            # Only discard a failed placement. Other user comments can already
            # be orphaned, including after a change to the function's types.
            if not saved:
                cfunc.set_user_cmt(tl, previous)
                cfunc.refresh_func_ctext()
                if native_saved:
                    cfunc.save_user_cmts()
    return not comment


@tool
@idasync
def set_comments(items: list[CommentOp] | CommentOp) -> list[SetCommentResult]:
    """Set an instruction comment and mirror it in Hex-Rays when possible. Notes from instructions sharing a pseudocode location are kept in address order. Replacing or clearing one note preserves the others. Results report both writes and the mirrored decompiler_addr when available. Set show_placement on an item to count rendered comment lines matching its first nonempty line and return up to three examples after the batch. An empty string clears the annotation. Unrelated orphaned Hex-Rays comments are preserved."""
    if isinstance(items, dict):
        items = [items]

    # Security: limit batch size (each comment triggers decompilation)
    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results = []
    placements = {}
    for item in items:
        addr_str = item.get("addr", "")
        comment = item.get("comment", "")
        disassembly_written = False

        try:
            ea = parse_address(addr_str)

            old_disasm = ida_bytes.get_cmt(ea, False)
            if not ida_bytes.is_mapped(ea) or not idaapi.set_cmt(ea, comment, False):
                results.append(
                    {
                        "addr": addr_str,
                        "ok": False, "disassembly": False, "decompiler": False,
                        "error": f"Failed to set disassembly comment at {hex(ea)}",
                    }
                )
                continue
            disassembly_written = True

            if not ida_hexrays.init_hexrays_plugin():
                results.append({"addr": addr_str, "ok": True, "disassembly": True, "decompiler": False})
                continue

            try:
                cfunc = decompile_checked(ea, fresh=True)
            except IDAError:
                results.append({"addr": addr_str, "ok": True, "disassembly": True, "decompiler": False})
                continue

            if ea == cfunc.entry_ea:
                applied = bool(idc.set_func_cmt(ea, comment, True))
                cfunc.refresh_func_ctext()
                results.append({"addr": addr_str, "ok": applied, "disassembly": True, "decompiler": applied,
                                "decompiler_addr": hex(ea)})
                if applied and item.get("show_placement") and comment:
                    placements.setdefault(cfunc.entry_ea, []).append((results[-1], comment))
                continue

            eamap = cfunc.get_eamap()
            try:
                nearest_ea = eamap[ea][0].ea if ea in eamap and len(eamap[ea]) else None
            except ValueError:
                # The SDK exposes an epilogue sentinel instead of a citem_t here.
                nearest_ea = None
            if nearest_ea is None:
                results.append(
                    {
                        "addr": addr_str,
                        "ok": False, "disassembly": True, "decompiler": False,
                        "error": f"Failed to set decompiler comment at {hex(ea)}",
                    }
                )
                continue
            if _set_tree_comment(cfunc, nearest_ea, ea, old_disasm, comment):
                results.append({"addr": addr_str, "ok": True, "disassembly": True, "decompiler": True,
                                "decompiler_addr": hex(nearest_ea)})
                if item.get("show_placement") and comment:
                    placements.setdefault(cfunc.entry_ea, []).append((results[-1], comment))
            else:
                results.append(
                    {
                        "addr": addr_str,
                        "ok": False, "disassembly": True, "decompiler": False,
                        "error": f"Failed to set decompiler comment at {hex(ea)}",
                    }
                )
        except Exception as e:
            results.append({"addr": addr_str, "ok": False, "disassembly": disassembly_written,
                            "decompiler": False, "error": str(e)})

    for entry, requests in placements.items():
        try:
            final = decompile_checked(entry, fresh=True)
            lines = [ida_lines.tag_remove(line.line).strip() for line in final.get_pseudocode()]
            for row, note in requests:
                row["placement"] = _comment_placement(lines, note)
        except IDAError as exc:
            for row, _ in requests:
                row["placement"] = {"error": str(exc)}
    return results


@tool
@idasync
def patch_asm(items: list[AsmPatchOp] | AsmPatchOp) -> list[dict]:
    """Patch assembly instructions at addresses"""
    if isinstance(items, dict):
        items = [items]

    # Security: limit batch size
    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results = []
    for item in items:
        addr_str = item.get("addr", "")
        instructions = item.get("asm", "")

        try:
            ea = parse_address(addr_str)
            assembles = instructions.split(";")
            for assemble in assembles:
                assemble = assemble.strip()
                try:
                    (check_assemble, bytes_to_patch) = idautils.Assemble(ea, assemble)
                    if not check_assemble:
                        results.append(
                            {
                                "addr": addr_str,
                                "error": f"Failed to assemble: {assemble}",
                            }
                        )
                        break
                    ida_bytes.patch_bytes(ea, bytes_to_patch)
                    ea += len(bytes_to_patch)
                except Exception as e:
                    results.append(
                        {"addr": addr_str, "error": f"Failed at {hex(ea)}: {e}"}
                    )
                    break
            else:
                results.append({"addr": addr_str, "ok": True})
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results


def _rename_local(ea: int, old: str, new: str, batch_names: dict | None = None) -> None:
    if has_subscript_in_name(new):
        raise ValueError("A local name cannot contain square brackets. Use set_type for an array declaration.")
    cf = decompile_checked(ea, fresh=True)
    cf.get_pseudocode()
    variables = cf.get_lvars()
    if batch_names is None:
        batch_names = {}
    if ea not in batch_names:
        # Renaming loop index i can make Hex-Rays immediately rename j to i.
        names = {}
        for var in variables:
            if var.name:
                names[var.name] = local_id(ea, var) if var.name not in names else None
        batch_names[ea] = names
    names = batch_names[ea]
    target = names.get(old, old)
    if old in names or ":" in old:
        matches = [v for v in variables if local_id(ea, v) == target]
    else:
        matches = [v for v in variables if v.name == old]
    if not old or len(matches) != 1:
        raise ValueError("Expected one current local with the supplied name or local_id")
    if new and new != matches[0].name and any(v.name == new for v in cf.get_lvars()):
        raise ValueError("Another local or argument already uses the requested name")
    locator = ida_hexrays.lvar_locator_t(matches[0].location, matches[0].defea)
    previous = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(previous, ea)
    verified = False
    try:
        edit = ida_hexrays.lvar_saved_info_t()
        edit.ll = locator
        edit.name = new
        if new and not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_NAME, edit):
            raise ValueError("Hex-Rays rejected the local name")
        # Older IDBs can contain multiple named entries for one exact locator.
        # The SDK may update only the first, while Hex-Rays prints the last.
        if not new or sum(s.ll.compare(locator) == 0 for s in previous.lvvec) > 1:
            updated = ida_hexrays.lvar_uservec_t()
            ida_hexrays.restore_user_lvar_settings(updated, ea)
            for entry in updated.lvvec:
                if entry.ll.compare(locator) == 0 and entry.name:
                    entry.name = new
            ida_hexrays.save_user_lvar_settings(ea, updated)
        ida_hexrays.mark_cfunc_dirty(ea)
        fresh = decompile_checked(ea, fresh=True)
        fresh.get_pseudocode()
        current = [
            v for v in fresh.get_lvars()
            if v.defea == locator.defea and v.location.compare(locator.location) == 0
        ]
        if len(current) == 1:
            var = current[0]
            if new:
                verified = var.name == new
            else:
                # Stack and prototype names may still be marked as user names.
                if has_subscript_in_name(var.name):
                    raise ValueError(f"Hex-Rays still renders {var.name!r} after clearing the saved name. "
                                     "Supply a local identifier explicitly.")
                stored = ida_hexrays.lvar_uservec_t()
                ida_hexrays.restore_user_lvar_settings(stored, ea)
                verified = not any(s.name and s.ll.compare(locator) == 0 for s in stored.lvvec)
        if not verified:
            raise ValueError("Fresh pseudocode did not confirm the requested local name")
        # Later edits may intentionally use a name assigned earlier in this batch.
        if new:
            names[new] = local_id(ea, var)
        if old != new:
            names.pop(old, None)
    finally:
        if not verified:
            ida_hexrays.save_user_lvar_settings(ea, previous)
            ida_hexrays.mark_cfunc_dirty(ea)


@tool
@idasync
def rename(batch: RenameBatch) -> dict:
    """Rename functions, globals, locals, and stack variables. IDA-rejected function and global names return per-item errors without a dialog. For locals, old accepts a name or a local_id from list_locals. A batch binds starting names to their original locals even when Hex-Rays regenerates loop index names. Later edits can also use an explicitly assigned new name. Use an empty new name to restore automatic naming. Specify array dimensions with set_type because brackets in a local name corrupt pseudocode subscripts. Local renames are verified by definition and storage in fresh pseudocode. An unconfirmed rename restores the previous local settings."""

    def _normalize_items(items):
        """Convert single item or None to list"""
        if items is None:
            return []
        return [items] if isinstance(items, dict) else items

    # Security: limit total rename operations across all categories
    total_items = sum(
        len(_normalize_items(batch.get(cat)))
        for cat in ("func", "data", "local", "stack")
    )
    if total_items > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: {total_items} total renames exceeds maximum of {_MAX_BATCH_SIZE}")

    def _rename_funcs(items: list[FunctionRename]) -> list[dict]:
        results = []
        for item in items:
            try:
                ea = parse_address(item["addr"])
                error = _set_symbol_name(ea, item["name"])
                if error is None:
                    func = idaapi.get_func(ea)
                    if func:
                        refresh_decompiler_ctext(func.start_ea)
                results.append(
                    {
                        "addr": item["addr"],
                        "name": item["name"],
                        "ok": error is None,
                        "error": error,
                    }
                )
            except Exception as e:
                results.append({"addr": item.get("addr"), "error": str(e)})
        return results

    def _rename_globals(items: list[GlobalRename]) -> list[dict]:
        results = []
        for item in items:
            try:
                ea = idaapi.get_name_ea(idaapi.BADADDR, item["old"])
                if ea == idaapi.BADADDR and item["old"].lower().startswith("0x"):
                    ea = parse_address(item["old"])
                if (
                    ea == idaapi.BADADDR
                    or not idaapi.getseg(ea)
                    or ida_bytes.get_item_head(ea) != ea
                    or ida_bytes.is_code(ida_bytes.get_flags(ea))
                ):
                    results.append(
                        {
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": f"Global '{item['old']}' not found",
                        }
                    )
                    continue
                error = _set_symbol_name(ea, item["new"])
                results.append(
                    {
                        "old": item["old"],
                        "new": item["new"],
                        "ok": error is None,
                        "error": error,
                    }
                )
            except Exception as e:
                results.append({"old": item.get("old"), "error": str(e)})
        return results

    def _rename_locals(items: list[LocalRename]) -> list[dict]:
        results = []
        batch_names = {}
        for item in items:
            try:
                func = idaapi.get_func(parse_address(item["func_addr"]))
                if not func:
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": "No function found",
                        }
                    )
                    continue
                _rename_local(func.start_ea, item["old"], item["new"], batch_names)
                results.append(
                    {
                        "func_addr": item["func_addr"],
                        "old": item["old"],
                        "new": item["new"],
                        "ok": True,
                        "error": None,
                    }
                )
            except Exception as e:
                results.append({"func_addr": item.get("func_addr"), "old": item.get("old"),
                                "new": item.get("new"), "ok": False, "error": str(e)})
        return results

    def _rename_stack(items: list[StackRename]) -> list[dict]:
        results = []
        for item in items:
            try:
                func = idaapi.get_func(parse_address(item["func_addr"]))
                if not func:
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": "No function found",
                        }
                    )
                    continue

                frame_tif = ida_typeinf.tinfo_t()
                if not ida_frame.get_func_frame(frame_tif, func):
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": "No frame",
                        }
                    )
                    continue

                idx, udm = compat.tinfo_get_udm(frame_tif, item["old"])
                if not udm:
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": f"'{item['old']}' not found",
                        }
                    )
                    continue

                tid = frame_tif.get_udm_tid(idx)
                if ida_frame.is_special_frame_member(tid):
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": "Special frame member",
                        }
                    )
                    continue

                udm = ida_typeinf.udm_t()
                frame_tif.get_udm_by_tid(udm, tid)
                offset = udm.offset // 8
                if ida_frame.is_funcarg_off(func, offset):
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": "Argument member",
                        }
                    )
                    continue

                sval = ida_frame.soff_to_fpoff(func, offset)
                success = ida_frame.define_stkvar(func, item["new"], sval, udm.type)
                results.append(
                    {
                        "func_addr": item["func_addr"],
                        "old": item["old"],
                        "new": item["new"],
                        "ok": success,
                        "error": None if success else "Rename failed",
                    }
                )
            except Exception as e:
                results.append({"func_addr": item.get("func_addr"), "error": str(e)})
        return results

    # Process each category
    result = {}
    if "func" in batch:
        result["func"] = _rename_funcs(_normalize_items(batch["func"]))
        invalidate_funcs_cache()
    if "data" in batch:
        result["data"] = _rename_globals(_normalize_items(batch["data"]))
        invalidate_globals_cache()
    if "local" in batch:
        result["local"] = _rename_locals(_normalize_items(batch["local"]))
    if "stack" in batch:
        result["stack"] = _rename_stack(_normalize_items(batch["stack"]))

    return result


# ============================================================================
# Append-style Comment (non-destructive)
# ============================================================================


def _append_comment_text(current: str, new_text: str, *, dedupe: bool) -> tuple[str, bool]:
    """Merge new_text into current. Returns (merged_text, skipped_as_duplicate)."""
    normalized_new = new_text.strip()
    if dedupe and normalized_new:
        existing_entries = [line.strip() for line in current.splitlines()]
        if normalized_new in existing_entries:
            return current, True
    if not current:
        return new_text, False
    if not new_text:
        return current, False
    joiner = "" if current.endswith("\n") else "\n"
    return f"{current}{joiner}{new_text}", False


@tool
@idasync
def append_comments(
    items: list[CommentAppendOp] | CommentAppendOp,
) -> list[AppendCommentResult]:
    """Append comments at addresses, deduping exact text by default. Unlike
    set_comments (which overwrites), this preserves existing annotations — use
    it for incremental commentary. scope='auto' (default) writes a function
    comment when addr is a function start, otherwise a line comment; force
    with scope='func' or 'line'. dedupe=True skips writes when the exact
    stripped text already appears on its own line."""
    if isinstance(items, dict):
        items = [items]

    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results: list[AppendCommentResult] = []
    for item in items:
        addr_str = item.get("addr", "")
        comment = item.get("comment", "")
        scope = str(item.get("scope", "auto") or "auto").lower()
        dedupe = bool(item.get("dedupe", True))

        try:
            ea = parse_address(addr_str)
            if scope not in {"auto", "func", "line"}:
                results.append({"addr": addr_str, "error": f"Unsupported scope: {scope}"})
                continue
            if not ida_bytes.is_mapped(ea):
                results.append({"addr": addr_str, "error": f"Unmapped address {ea:#x}"})
                continue

            fn = idaapi.get_func(ea)
            use_func_comment = scope == "func" or (
                scope == "auto" and fn is not None and fn.start_ea == ea
            )

            if use_func_comment:
                if fn is None:
                    results.append({"addr": addr_str, "error": f"No function found at {hex(ea)}"})
                    continue
                target_ea = fn.start_ea
                current = idc.get_func_cmt(target_ea, False) or ""
                new_comment, skipped = _append_comment_text(current, comment, dedupe=dedupe)
                if skipped:
                    results.append({"addr": addr_str, "scope": "func", "skipped": True})
                    continue
                if not idc.set_func_cmt(target_ea, new_comment, False):
                    results.append({
                        "addr": addr_str,
                        "error": f"Failed to set function comment at {hex(target_ea)}",
                    })
                    continue
                results.append({"addr": addr_str, "scope": "func", "appended": True})
                continue

            current = idaapi.get_cmt(ea, False) or ""
            new_comment, skipped = _append_comment_text(current, comment, dedupe=dedupe)
            if skipped:
                results.append({"addr": addr_str, "scope": "line", "skipped": True})
                continue
            if not idaapi.set_cmt(ea, new_comment, False):
                results.append({
                    "addr": addr_str,
                    "error": f"Failed to set disassembly comment at {hex(ea)}",
                })
                continue
            results.append({"addr": addr_str, "scope": "line", "appended": True})
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results


# ============================================================================
# Code / Function Definition & Undefinition
# ============================================================================


# Cap on the number of bytes a single undefine call may affect. Prevents a
# stray `end` address or oversized `size` from wiping large regions of the
# IDB. Mirrors this project's 1 MB memory read/write caps in spirit.
_MAX_UNDEFINE_BYTES = 16 * 1024 * 1024


@tool
@idasync
def define_func(items: list[DefineOp] | DefineOp) -> list[DefineResult]:
    """Define a function at each given address. IDA infers bounds unless an
    explicit end address is provided. Returns {addr, start, end} on success or
    {addr, start, error} if the function already exists or add_func fails.
    Use this when IDA auto-analysis missed a function entry point."""
    if isinstance(items, dict):
        items = [items]

    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results: list[DefineResult] = []
    had_success = False
    for item in items:
        addr_str = item.get("addr", "")
        end_str = item.get("end", "")

        try:
            start_ea = parse_address(addr_str)
            if not idaapi.is_loaded(start_ea):
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": f"Address {hex(start_ea)} is not mapped in the IDB",
                })
                continue
            end_ea = parse_address(end_str) if end_str else idaapi.BADADDR

            if end_ea != idaapi.BADADDR and end_ea <= start_ea:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "end": hex(end_ea),
                    "error": f"Invalid range: end ({hex(end_ea)}) must be greater than start ({hex(start_ea)})",
                })
                continue

            existing = idaapi.get_func(start_ea)
            if existing and existing.start_ea == start_ea:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": "Function already exists at this address",
                })
                continue
            if existing and existing.start_ea != start_ea:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": (
                        f"Address {hex(start_ea)} is inside function at "
                        f"{hex(existing.start_ea)}; cannot start a new function here"
                    ),
                })
                continue

            if ida_funcs.add_func(start_ea, end_ea):
                func = idaapi.get_func(start_ea)
                had_success = True
                results.append({
                    "addr": addr_str,
                    "start": hex(func.start_ea),
                    "end": hex(func.end_ea),
                })
            else:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": "define_func failed",
                })
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    if had_success:
        invalidate_funcs_cache()
        invalidate_globals_cache()

    return results


@tool
@idasync
def define_code(items: list[DefineOp] | DefineOp) -> list[DefineResult]:
    """Convert raw bytes to a code instruction at each given address. Returns
    {addr, ea, length} on success (length is the instruction byte length) or
    {addr, ea, error} if create_insn failed. Use this when IDA classified an
    instruction as data or failed to decode."""
    if isinstance(items, dict):
        items = [items]

    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results: list[DefineResult] = []
    for item in items:
        addr_str = item.get("addr", "")

        try:
            ea = parse_address(addr_str)
            if not idaapi.is_loaded(ea):
                results.append({
                    "addr": addr_str,
                    "ea": hex(ea),
                    "error": f"Address {hex(ea)} is not mapped in the IDB",
                })
                continue
            length = ida_ua.create_insn(ea)
            if length > 0:
                results.append({"addr": addr_str, "ea": hex(ea), "length": length})
            else:
                results.append({
                    "addr": addr_str,
                    "ea": hex(ea),
                    "error": "Failed to create instruction",
                })
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results


@tool
@idasync
def undefine(items: list[UndefineOp] | UndefineOp) -> list[DefineResult]:
    """Undefine item(s) at each address, converting them back to raw bytes.
    Size is determined from `end` (exclusive) or `size`; defaults to 1 byte.
    Uses ida_bytes.DELIT_EXPAND so adjacent items spanning into the range are
    fully removed. Returns {addr, start, size} on success."""
    if isinstance(items, dict):
        items = [items]

    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results: list[DefineResult] = []
    for item in items:
        addr_str = item.get("addr", "")
        end_str = item.get("end", "")
        size = item.get("size", 0)

        try:
            start_ea = parse_address(addr_str)
            if not idaapi.is_loaded(start_ea):
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": f"Address {hex(start_ea)} is not mapped in the IDB",
                })
                continue

            if end_str:
                end_ea = parse_address(end_str)
                nbytes = end_ea - start_ea
            elif size:
                nbytes = size
            else:
                nbytes = 1

            if nbytes <= 0:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": f"Invalid range: {nbytes} bytes",
                })
                continue

            if nbytes > _MAX_UNDEFINE_BYTES:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": (
                        f"Range too large: {nbytes} bytes exceeds "
                        f"_MAX_UNDEFINE_BYTES ({_MAX_UNDEFINE_BYTES}). "
                        "Split into smaller undefine calls."
                    ),
                })
                continue

            if ida_bytes.del_items(start_ea, ida_bytes.DELIT_EXPAND, nbytes):
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "size": nbytes,
                })
            else:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": "undefine failed",
                })
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results
