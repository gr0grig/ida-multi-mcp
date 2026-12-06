"""Settings exposed by the selected IDA worker."""

from typing import Annotated

import ida_hexrays
import ida_ida

from .rpc import tool
from .sync import IDAError, idasync


# IDA stores these inf fields in the current database. The last tuple element
# is the SDK field suffix for both its getter and setter.
_DATABASE = {
    "IDA_XREFNUM": ("Maximum cross-references displayed per item", "references", 0, 255, "xrefnum"),
    "IDA_INDENT": ("Disassembly instruction indentation", "columns", 0, 255, "indent"),
    "IDA_CMT_INDENT": ("Disassembly comment indentation", "columns", 0, 255, "cmt_indent"),
}
_DECOMPILER = {
    "MAX_FUNCSIZE": ("Maximum function size accepted by Hex-Rays", "KiB", 1, 0x7fffffff),
    "MAX_STRLIT_LENGTH": ("Maximum string literal length printed in pseudocode", "characters", 1, 0x7fffffff),
    "RIGHT_MARGIN": ("Preferred pseudocode line width", "columns", 1, 0x7fffffff),
}
# The Hex-Rays Python SDK exposes a directive setter but no corresponding
# getter. A value from hexrays.cfg may differ from the effective runtime value.
_last_applied = {}
_MASKED_XOR = "MCP_FOLD_MASKED_XOR"


def _describe(name):
    if name == _MASKED_XOR:
        from ida_multi_mcp import masked_xor

        return dict(name=name, description="Simplify matching masked XOR updates of 16-bit stack locals in Hex-Rays (0 off, 1 on)",
                    unit="boolean", minimum=0, maximum=1, scope="database",
                    value=int(masked_xor.enabled()), value_source="live")
    if name in _DATABASE:
        description, unit, low, high, field = _DATABASE[name]
        value = getattr(ida_ida, "inf_get_" + field)()
        scope, source = "database", "live"
    else:
        description, unit, low, high = _DECOMPILER[name]
        value = _last_applied.get(name)
        scope = "decompiler_session"
        source = "last_applied_by_mcp" if value is not None else "unavailable"
    return dict(name=name, description=description, unit=unit, minimum=low, maximum=high,
                scope=scope, value=value, value_source=source)


@tool
@idasync
def ida_settings(
    action: Annotated[str, "List supported settings, inspect one, or apply an integer value"] = "list",
    name: Annotated[str, "Setting name returned by list, e.g. MAX_FUNCSIZE"] = "",
    value: Annotated[int | None, "Value for set; MAX_FUNCSIZE is measured in KiB"] = None,
) -> dict:
    """Inspect or change settings in the selected IDA instance. Database values have native readback and persist on IDB save. Hex-Rays directives last for the current decompiler session; get reports the last value applied by MCP when available. On a MERR_FUNCSIZE failure, raise MAX_FUNCSIZE and retry decompilation. Successful decompiler changes clear its pseudocode cache."""
    if action == "list":
        if name or value is not None:
            raise IDAError("list takes no name or value")
        return {"settings": [_describe(key) for key in (*_DECOMPILER, *_DATABASE, _MASKED_XOR)]}
    if action not in ("get", "set"):
        raise IDAError("Expected action list, get or set")
    if name not in _DATABASE and name not in _DECOMPILER and name != _MASKED_XOR:
        raise IDAError("Unknown setting; use action=list for supported names")
    setting = _describe(name)
    if action == "get":
        if value is not None:
            raise IDAError("get takes no value")
        return setting
    if type(value) is not int or not setting["minimum"] <= value <= setting["maximum"]:
        raise IDAError(f"{name} requires an integer in {setting['minimum']}..{setting['maximum']}")
    if name == _MASKED_XOR:
        from ida_multi_mcp import masked_xor

        masked_xor.configure(value)
    elif name in _DATABASE:
        field = _DATABASE[name][-1]
        if not getattr(ida_ida, "inf_set_" + field)(value) or getattr(ida_ida, "inf_get_" + field)() != value:
            raise IDAError(f"IDA could not verify {name}={value}")
    else:
        if not ida_hexrays.init_hexrays_plugin():
            raise IDAError("Hex-Rays is unavailable in this instance")
        if not ida_hexrays.change_hexrays_config(f"{name} = {value}"):
            raise IDAError(f"Hex-Rays rejected {name}={value}")
        _last_applied[name] = value
        ida_hexrays.clear_cached_cfuncs()
    return _describe(name)
