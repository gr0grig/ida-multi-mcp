from typing import Annotated
import ast
import io
import keyword
from itertools import islice
import sys
import threading
import time
import uuid
from contextlib import contextmanager
import idaapi
import idc
import ida_bytes
import ida_dbg
import ida_entry
import ida_frame
import ida_funcs
import ida_hexrays
import ida_ida
import ida_kernwin
import ida_lines
import ida_nalt
import ida_name
import ida_segment
import ida_typeinf
import ida_xref

from .rpc import tool, unsafe
from .sync import idasync, CancelledError
from .utils import parse_address, get_function
from ..identity import read_input_fingerprint

# ============================================================================
# Python Evaluation
# ============================================================================


_OPTIONAL_IDA_MODULE_CACHE: dict[str, object | None] = {}
_PY_CONTEXTS: dict[str, dict] = {}
_PY_CONTEXT_SCOPE: tuple | None = None
_MAX_PY_CONTEXTS = 32


def clear_python_contexts() -> None:
    """Release Python objects before closing or switching the owning IDB."""
    global _PY_CONTEXT_SCOPE
    _PY_CONTEXTS.clear()
    _PY_CONTEXT_SCOPE = None


def _ensure_context_database() -> None:
    global _PY_CONTEXT_SCOPE
    path = idc.get_idb_path()
    if not path:
        raise ValueError("A Python context requires an open IDA database")
    fingerprint = read_input_fingerprint() or {}
    scope = (path, fingerprint.get("algorithm"), fingerprint.get("digest"))
    if scope != _PY_CONTEXT_SCOPE:
        clear_python_contexts()
        _PY_CONTEXT_SCOPE = scope


def _get_python_context(context_id: str) -> dict:
    _ensure_context_database()
    if context_id not in _PY_CONTEXTS:
        raise ValueError("Unknown Python context. Create one with py_context(action='create') in this instance")
    return _PY_CONTEXTS[context_id]


def _python_context_info(context_id: str, record: dict, include_variables: bool = False) -> dict:
    namespace = record["namespace"] or {}
    names = sorted(name for name in namespace
                   if not name.startswith("__") and name not in record["reserved_names"])
    result = {"context_id": context_id, "name": record["name"],
              "created_at": record["created_at"], "last_used_at": record["last_used_at"],
              "executions": record["executions"], "last_status": record["last_status"],
              "variable_count": len(names)}
    if include_variables:
        # Do not call repr() on stored IDA objects just to inspect a context.
        result["variables"] = [{"name": name, "type": type(namespace[name]).__name__}
                               for name in names[:500]]
    return result


@tool
@idasync
def py_context(
    action: Annotated[str, "create | list | inspect | reset | delete"],
    context_id: Annotated[str, "Context ID returned by create; required for inspect/reset/delete"] = "",
    name: Annotated[str, "Optional human-readable label for a new context"] = "",
) -> dict:
    """Manage isolated, in-memory Python namespaces for the current IDA database.

    create returns a context_id; pass it to py_eval to retain variables,
    functions and imported IDA modules across calls. list returns metadata;
    inspect lists user variable names and types without evaluating their repr.
    reset clears one namespace and its execution counters; delete releases it.
    Contexts survive MCP client reconnects while this IDA/IDB stays open. They
    are not saved to disk and are cleared on database close/switch or IDA exit.
    At most 32 contexts may exist per database. Calls run on IDA's main thread.
    """
    try:
        _ensure_context_database()
        if action == "create":
            if len(_PY_CONTEXTS) >= _MAX_PY_CONTEXTS:
                raise ValueError("Python context limit reached (32); delete an unused context")
            token = uuid.uuid4().hex
            now = time.time()
            record = {"name": name, "namespace": None, "reserved_names": set(),
                      "created_at": now, "last_used_at": None, "executions": 0,
                      "last_status": "new"}
            _PY_CONTEXTS[token] = record
            return _python_context_info(token, record)
        if action == "list":
            return {"contexts": [_python_context_info(token, record)
                                 for token, record in _PY_CONTEXTS.items()],
                    "count": len(_PY_CONTEXTS), "database": _PY_CONTEXT_SCOPE[0]}
        if action not in ("inspect", "reset", "delete"):
            raise ValueError("action must be create, list, inspect, reset, or delete")
        record = _get_python_context(context_id)
        if action == "delete":
            del _PY_CONTEXTS[context_id]
            return {"context_id": context_id, "deleted": True}
        if action == "reset":
            record.pop("analysis_snapshot", None)
            record.update(namespace=None, reserved_names=set(), executions=0,
                          last_used_at=None, last_status="new")
        return _python_context_info(context_id, record, include_variables=True)
    except ValueError as exc:
        return {"error": str(exc)}


def _lazy_ida_import(module_name, globals=None, locals=None, fromlist=(), level=0):
    # Security: only allow IDA-related module imports.
    allowed_prefixes = ("ida_", "idaapi", "idautils", "idc")
    if level != 0 or not any(module_name.startswith(p) for p in allowed_prefixes):
        raise ImportError(
            f"Module '{module_name}' is not allowed in py_eval. "
            "Only IDA modules (ida_*, idaapi, idautils, idc) are permitted."
        )
    try:
        return __import__(module_name, globals, locals, fromlist, level)
    except ImportError:
        # Module not available in this IDA build — bind None so user code can
        # guard with `if mod is not None`. This is expected for optional
        # modules. Expected misses remain bindable as None, while explicit
        # imports are retried on each call in case the module becomes available.
        return None


def _optional_ida_import(module_name):
    """Load an optional prebound IDA module once across py_eval calls."""
    if module_name not in _OPTIONAL_IDA_MODULE_CACHE:
        _OPTIONAL_IDA_MODULE_CACHE[module_name] = _lazy_ida_import(module_name)
    return _OPTIONAL_IDA_MODULE_CACHE[module_name]


@contextmanager
def _silent_type_declarations():
    """Keep IDAPython's native type class and silence C parsing on the request thread."""
    cls = ida_typeinf.tinfo_t
    original = cls.__init__
    owner = threading.get_ident()

    def initialize(instance, *args, **kwargs):
        if (args and isinstance(args[0], str) and len(args) <= 3
                and threading.get_ident() == owner):
            decl = args[0]
            til = args[1] if len(args) > 1 else None
            flags = args[2] if len(args) > 2 else 0
            args = (decl, til, flags | ida_typeinf.PT_SIL)
        original(instance, *args, **kwargs)

    try:
        cls.__init__ = initialize
        yield
    finally:
        cls.__init__ = original


def _execute_py_eval_code(code: str, exec_globals: dict, persistent: bool = False, raw: bool = False):
    tree = ast.parse(code, mode="exec")

    def _eval_expr(expr_node: ast.expr):
        expr = ast.Expression(expr_node)
        ast.fix_missing_locations(expr)
        value = eval(compile(expr, "<py_eval>", "eval"), exec_globals)
        # Return None (not "None") so py_eval's `result_value or ""` renders
        # a None result as "" — preserving the original output contract where
        # a statement that produces no value yields an empty result string.
        return value if raw or value is None else str(value)

    if len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr):
        return _eval_expr(tree.body[0].value)

    before_keys = set(exec_globals.keys())
    previous_result = exec_globals.get("result")
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        prefix = ast.Module(body=tree.body[:-1], type_ignores=tree.type_ignores)
        ast.fix_missing_locations(prefix)
        if prefix.body:
            exec(compile(prefix, "<py_eval>", "exec"), exec_globals)
        return _eval_expr(tree.body[-1].value)

    exec(compile(tree, "<py_eval>", "exec"), exec_globals)
    if "result" in exec_globals and (not persistent or "result" not in before_keys
                                     or exec_globals["result"] is not previous_result):
        return exec_globals["result"] if raw else str(exec_globals["result"])

    new_keys = [
        key
        for key in exec_globals.keys()
        if key not in before_keys and not key.startswith("__")
    ]
    if new_keys:
        value = exec_globals[new_keys[-1]]
        return value if raw else str(value)
    return None


def _result_preview(value):
    """Bound preview cost even for nested or user-defined objects."""
    kind = type(value)
    if kind is str:
        return value if len(value) <= 80 else value[:79] + "…"
    if kind is float:
        return repr(value)
    if kind is bool or value is None:
        return value
    if kind is int and value.bit_length() <= 128:
        return value
    return {"type": kind.__name__}


@tool
@idasync
@unsafe
def py_eval(
    code: Annotated[str, "Python code"],
    context_id: Annotated[str, "Optional context ID from py_context(create); omit for independent, stateless execution"] = "",
    save_as: Annotated[str, "Store the result under this context variable and return a bounded summary"] = "",
) -> dict:
    """Execute Python code in IDA context.
    Returns dict with result/stdout/stderr.
    Has access to all IDA API modules.
    Use save_as with a context to retain the native result and return a bounded summary.
    Supports Jupyter-style evaluation. Omit context_id for a fresh namespace;
    pass a py_context(create) ID to reuse variables, functions and IDA imports.
    Each context belongs to this IDB and is cleared on database close/switch.
    Prebound IDA helpers and restricted builtins are refreshed on every call.
    Invalid C declarations passed to tinfo_t raise a Python error silently.
    Errors/cancellation can leave partial Python and IDB changes; reset the
    context explicitly when needed. Contexts are in memory, not disk snapshots.
    """
    # Capture stdout/stderr
    stdout_capture = io.StringIO()
    stderr_capture = io.StringIO()
    old_stdout = sys.stdout
    old_stderr = sys.stderr
    context = None

    try:
        sys.stdout = stdout_capture
        sys.stderr = stderr_capture
        if context_id:
            context = _get_python_context(context_id)
            context["last_used_at"] = time.time()
            context["executions"] += 1
            context["last_status"] = "running"

        # Security: restricted builtins - remove dangerous functions that enable
        # arbitrary file/network/process access outside IDA's analysis context.

        # Wrap getattr/setattr to block dunder attribute access (sandbox escape prevention)
        def _safe_getattr(obj, name, *default):
            if isinstance(name, str) and name.startswith("__") and name.endswith("__"):
                raise AttributeError(f"Access to dunder attribute '{name}' is blocked in py_eval")
            return getattr(obj, name, *default)

        def _safe_setattr(obj, name, value):
            if isinstance(name, str) and name.startswith("__") and name.endswith("__"):
                raise AttributeError(f"Setting dunder attribute '{name}' is blocked in py_eval")
            return setattr(obj, name, value)

        _safe_builtins = {
            # Core types and conversions
            "True": True, "False": False, "None": None,
            "int": int, "float": float, "str": str, "bool": bool,
            "bytes": bytes, "bytearray": bytearray, "complex": complex,
            "list": list, "tuple": tuple, "dict": dict, "set": set, "frozenset": frozenset,
            # Utility functions
            "abs": abs, "all": all, "any": any, "bin": bin, "chr": chr, "ord": ord,
            "divmod": divmod, "enumerate": enumerate, "filter": filter,
            "format": format, "getattr": _safe_getattr, "hasattr": hasattr,
            "hash": hash, "hex": hex, "id": id, "isinstance": isinstance,
            "issubclass": issubclass, "iter": iter, "len": len, "map": map,
            "max": max, "min": min, "next": next, "oct": oct, "pow": pow,
            "print": print, "range": range, "repr": repr, "reversed": reversed,
            "round": round, "setattr": _safe_setattr, "slice": slice, "sorted": sorted,
            "sum": sum, "zip": zip,
            "callable": callable, "property": property,
            "staticmethod": staticmethod, "classmethod": classmethod,
            # Exceptions (needed for try/except)
            "Exception": Exception, "ValueError": ValueError, "TypeError": TypeError,
            "KeyError": KeyError, "IndexError": IndexError, "AttributeError": AttributeError,
            "RuntimeError": RuntimeError, "StopIteration": StopIteration,
            "NotImplementedError": NotImplementedError, "ZeroDivisionError": ZeroDivisionError,
            # Restricted import - only IDA modules allowed
            "__import__": _lazy_ida_import,
        }

        exec_globals = {
            "__builtins__": _safe_builtins,
            "__name__": "__py_eval__",
            "idaapi": idaapi,
            "idc": idc,
            "idautils": _optional_ida_import("idautils"),
            "ida_allins": _optional_ida_import("ida_allins"),
            "ida_auto": _optional_ida_import("ida_auto"),
            "ida_bitrange": _optional_ida_import("ida_bitrange"),
            "ida_bytes": ida_bytes,
            "ida_dbg": ida_dbg,
            "ida_dirtree": _optional_ida_import("ida_dirtree"),
            "ida_diskio": _optional_ida_import("ida_diskio"),
            "ida_entry": ida_entry,
            "ida_expr": _optional_ida_import("ida_expr"),
            "ida_fixup": _optional_ida_import("ida_fixup"),
            "ida_fpro": _optional_ida_import("ida_fpro"),
            "ida_frame": ida_frame,
            "ida_funcs": ida_funcs,
            "ida_gdl": _optional_ida_import("ida_gdl"),
            "ida_graph": _optional_ida_import("ida_graph"),
            "ida_hexrays": ida_hexrays,
            "ida_ida": ida_ida,
            "ida_idd": _optional_ida_import("ida_idd"),
            "ida_idp": _optional_ida_import("ida_idp"),
            "ida_ieee": _optional_ida_import("ida_ieee"),
            "ida_kernwin": ida_kernwin,
            "ida_libfuncs": _optional_ida_import("ida_libfuncs"),
            "ida_lines": ida_lines,
            "ida_loader": _optional_ida_import("ida_loader"),
            "ida_merge": _optional_ida_import("ida_merge"),
            "ida_mergemod": _optional_ida_import("ida_mergemod"),
            "ida_moves": _optional_ida_import("ida_moves"),
            "ida_nalt": ida_nalt,
            "ida_name": ida_name,
            "ida_netnode": _optional_ida_import("ida_netnode"),
            "ida_offset": _optional_ida_import("ida_offset"),
            "ida_pro": _optional_ida_import("ida_pro"),
            "ida_problems": _optional_ida_import("ida_problems"),
            "ida_range": _optional_ida_import("ida_range"),
            "ida_regfinder": _optional_ida_import("ida_regfinder"),
            "ida_registry": _optional_ida_import("ida_registry"),
            "ida_search": _optional_ida_import("ida_search"),
            "ida_segment": ida_segment,
            "ida_segregs": _optional_ida_import("ida_segregs"),
            "ida_srclang": _optional_ida_import("ida_srclang"),
            "ida_strlist": _optional_ida_import("ida_strlist"),
            "ida_struct": _optional_ida_import("ida_struct"),
            "ida_tryblks": _optional_ida_import("ida_tryblks"),
            "ida_typeinf": ida_typeinf,
            "ida_ua": _optional_ida_import("ida_ua"),
            "ida_undo": _optional_ida_import("ida_undo"),
            "ida_xref": ida_xref,
            "ida_enum": _optional_ida_import("ida_enum"),
            "parse_address": parse_address,
            "get_function": get_function,
        }

        if save_as and (context is None or not save_as.isidentifier() or keyword.iskeyword(save_as)
                        or save_as.startswith("_") or save_as in exec_globals or save_as in _safe_builtins):
            raise ValueError("save_as requires a context and a non-reserved Python variable name")
        if context is not None:
            if context["namespace"] is None:
                context["namespace"] = exec_globals
                context["reserved_names"] = set(exec_globals)
            else:
                context["namespace"].update(exec_globals)
                exec_globals = context["namespace"]
        with _silent_type_declarations():
            if save_as:
                value = _execute_py_eval_code(code, exec_globals, persistent=True, raw=True)
                exec_globals[save_as] = value
                summary = {"name": save_as, "type": type(value).__name__}
                if type(value) in (list, tuple, dict, str, bytes):
                    summary["count"] = len(value)
                if type(value) in (list, tuple, dict):
                    summary["preview"] = [_result_preview(v) for v in islice(value, 3)]
                else:
                    summary["preview"] = _result_preview(value)
                result_value = ""
            else:
                result_value = _execute_py_eval_code(code, exec_globals, persistent=context is not None)
        if context is not None:
            context["last_status"] = "ok"

        # Collect output
        stdout_text = stdout_capture.getvalue()
        stderr_text = stderr_capture.getvalue()

        result = {
            **({"summary": summary} if save_as else {}),
            "result": result_value or "",
            "stdout": stdout_text,
            "stderr": stderr_text,
        }
        if context is not None:
            result["context_id"] = context_id
        return result

    except Exception as exc:
        import traceback
        if context is not None:
            context["last_status"] = "cancelled" if isinstance(exc, CancelledError) else "error"
        if isinstance(exc, CancelledError):
            raise

        result = {
            "result": "",
            "stdout": stdout_capture.getvalue(),
            "stderr": stderr_capture.getvalue() + traceback.format_exc(),
        }
        if context is not None:
            result["context_id"] = context_id
        return result
    finally:
        sys.stdout = old_stdout
        sys.stderr = old_stderr
