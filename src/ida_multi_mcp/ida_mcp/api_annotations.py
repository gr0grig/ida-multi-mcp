"""Persist and verify instruction-level Hex-Rays annotations."""
from contextlib import contextmanager
from difflib import unified_diff
from typing import Annotated

import ida_bytes
import ida_funcs
import ida_hexrays as hx
import ida_idaapi
import ida_lines
import ida_ua

from .rpc import tool
from .sync import idasync
from .utils import parse_address


def _instruction(addr):
    ea = parse_address(addr)
    func = ida_funcs.get_func(ea)
    insn = ida_ua.insn_t()
    if not func or not ida_bytes.is_code(ida_bytes.get_flags(ea)) or not ida_ua.decode_insn(insn, ea):
        raise ValueError("Select the start of an instruction inside a function")
    return ea, func.start_ea, insn.get_canon_mnem()


def _fresh(entry):
    hx.mark_cfunc_dirty(entry)
    cf = hx.decompile(entry, None, hx.DECOMP_NO_CACHE)
    if not cf:
        raise ValueError("Could not decompile the containing function")
    cf.get_pseudocode()
    return cf


def _changes(before, after):
    lines = list(unified_diff(before.splitlines(), after.splitlines(), n=2, lineterm=""))
    return {"diff": "\n".join(lines[:100]), "diff_truncated": len(lines) > 100}


@contextmanager
def _user_calls(entry):
    calls = hx.udcall_map_new()
    try:
        hx.restore_user_defined_calls(calls, entry)
        yield calls
    finally:
        hx.udcall_map_free(calls)


def _intrinsic_at(calls, ea):
    it = hx.udcall_map_find(calls, ea)
    if it == hx.udcall_map_end(calls):
        return None
    call = hx.udcall_map_second(it)
    return {"name": call.name, "type": str(call.tif)}


@tool
@idasync
def set_instruction_intrinsic(
    addr: Annotated[str, "Exact instruction address"],
    declaration: Annotated[str, "Hex-Rays call declaration with a name, input and result register locations"] = "",
    action: Annotated[str, "inspect, preview, apply or clear"] = "inspect",
) -> dict:
    """Model one machine instruction as a user-defined call in pseudocode. For example, use unsigned __int64 __usercall __spoils<> _xgetbv@<edx:eax>(unsigned index@<ecx>);. A scattered return can describe CPUID's four output registers. Preview returns a pseudocode diff and restores the prior annotation. Apply and clear verify the saved mapping and fresh decompilation. Use idb_save to persist edits to disk."""
    ea, entry, mnemonic = _instruction(addr)
    if action not in ("inspect", "preview", "apply", "clear"):
        raise ValueError("Expected inspect, preview, apply or clear")
    result = {"addr": hex(ea), "function": hex(entry), "instruction": mnemonic}
    with _user_calls(entry) as original:
        previous = _intrinsic_at(original, ea)
        result["previous"] = previous
        if action == "inspect":
            return dict(result, current=previous)
        replacement = None
        expected = None
        if action != "clear":
            replacement = hx.udcall_t()
            if not declaration.strip() or not hx.parse_user_call(replacement, declaration, True):
                raise ValueError("Invalid Hex-Rays intrinsic declaration")
            expected = {"name": replacement.name, "type": str(replacement.tif)}
        if previous == expected:
            return dict(result, current=previous, changed=False, diff="", diff_truncated=False)
        before = str(_fresh(entry))
        keep = False
        with _user_calls(entry) as edited:
            it = hx.udcall_map_find(edited, ea)
            if it != hx.udcall_map_end(edited):
                hx.udcall_map_erase(edited, it)
            if replacement is not None:
                hx.udcall_map_insert(edited, ea, replacement)
            try:
                hx.save_user_defined_calls(entry, edited)
                after = _fresh(entry)
                with _user_calls(entry) as verified:
                    if _intrinsic_at(verified, ea) != expected:
                        raise ValueError("Hex-Rays did not save the requested mapping")
                if expected and not any(
                    item.op == hx.cot_call and item.ea == ea
                    and item.cexpr.x.op == hx.cot_helper and item.cexpr.x.helper == expected["name"]
                    for item in after.treeitems
                ):
                    raise ValueError("The intrinsic call is absent from fresh pseudocode at this instruction")
                result.update(_changes(before, str(after)))
                keep = action != "preview"
                return dict(result, current=expected if keep else previous, proposed=expected, changed=keep)
            finally:
                if not keep:
                    hx.save_user_defined_calls(entry, original)
                    hx.mark_cfunc_dirty(entry)
