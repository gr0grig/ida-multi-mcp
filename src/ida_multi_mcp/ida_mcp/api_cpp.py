"""Read C++ ABI metadata, symbols and Hex-Rays evidence from the current database."""

from itertools import islice
import re
from typing import Annotated

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_idp
import ida_loader
import ida_name
import ida_segment
import idautils

from . import cpp_coroutine, cpp_coroutine_pe
from .cpp_rtti import (
    InvalidLayout,
    TableParser,
    gnu2_name,
    read_bytes,
    read_pointer,
    read_record,
    read_cstring,
    signed_word,
)
from .rpc import tool
from .sync import idasync
from .utils import parse_address


def _arm32():
    return (
        ida_ida.inf_is_32bit_exactly() and ida_ida.inf_get_procname().lower() == "arm"
    )


def _code_target(table, width, *, relative_to=None, opd=None):
    target = read_pointer(table, width)
    if target and relative_to is not None:
        target = relative_to + signed_word(target, width)
        if not 0 < target < ida_idaapi.BADADDR:
            return None
    if not target:
        return None
    if opd:
        descriptor = opd.resolve(target)
        if descriptor:
            return descriptor[0]
        if ida_ida.inf_get_procname().lower() == "hppa":
            return opd.imported_entry(target)
        seg = ida_segment.getseg(target)
        return (
            target
            if seg and seg.type == ida_segment.SEG_XTRN and ida_name.get_ea_name(target)
            else None
        )
    if width == 4 and target & 1 and _arm32():
        target &= ~1
    seg = ida_segment.getseg(target)
    if not seg:
        return None
    if (
        seg.perm & ida_segment.SEGPERM_EXEC or seg.type == ida_segment.SEG_CODE
    ) and ida_bytes.is_loaded(target):
        return target
    if seg.type == ida_segment.SEG_XTRN and ida_name.get_ea_name(target):
        return target
    return None


def _function(table, width, opd=None):
    ea = _code_target(table, width, opd=opd)
    if ea:
        func = ida_funcs.get_func(ea)
        if func and func.start_ea == ea:
            return func
    return None


def _table_symbol(ea):
    return ida_name.get_ea_name(ea).startswith("??_7")


def _code_refs(ea):
    for ref in idautils.DataRefsTo(ea):
        if ida_bytes.is_code(ida_bytes.get_flags(ref)):
            yield ref


def _internal_null(pos, width, relative_to=None, opd=None):
    # Itanium permits null destructor slots in an abstract class. Require a later
    # callable slot, and stop at named tables and non-null metadata between them.
    if read_pointer(pos, width) != 0:
        return False
    for i in range(1, 17):
        ea = pos + i * width
        if _symbol(ida_name.get_ea_name(ea)):
            return False
        if _code_target(ea, width, relative_to=relative_to, opd=opd) is not None:
            return True
        if read_pointer(ea, width) != 0:
            return False
    return False


def _relative_table(reader, ea):
    if ea % 4 or not read_pointer(ea - 4, 4):
        return None
    if not (_code_target(ea, 4, relative_to=ea) or _internal_null(ea, 4, ea)):
        return None
    try:
        return reader.table(ea)
    except InvalidLayout:
        return None


def _identify(parser, ea, candidates):
    if ea % parser.width == 0 and not ida_ida.inf_is_be():
        symbol = ida_name.get_ea_name(ea)
        if symbol.startswith("__vtbl__"):
            from .cpp_cfront import table

            try:
                info, slots = table(ea, parser.width, symbol, _code_target)
                return (dict(info, cfront_slots=slots), []), None
            except InvalidLayout as exc:
                return None, str(exc)
    if parser.tendra and ea % 4 == 0 and read_pointer(ea + 10, 2) == 0xFFFF:
        try:
            return parser.tendra.table(ea, _code_target), None
        except InvalidLayout:
            pass
    if parser.metrowerks and ea % 4 == 0 and _code_target(ea + 8, 4):
        try:
            return parser.metrowerks.table(ea), None
        except InvalidLayout:
            # Big-endian PowerPC ELF can also contain an Itanium address point.
            pass
    if parser.gnu2 and ea % parser.alignment == 0:
        layout = parser.gnu2.layout(ea, _code_target)
        if layout:
            getter, top, fields = layout
            try:
                info, bases = parser.gnu2.table(getter, top)
                return (dict(evidence="gnu2_rtti", **fields, **info), bases), None
            except InvalidLayout as exc:
                return (
                    dict(
                        evidence="gnu2_symbol",
                        symbol=ida_name.get_ea_name(getter),
                        **fields,
                    ),
                    [],
                ), str(exc)
    if parser.relative:
        relative = _relative_table(parser.relative, ea)
        if relative:
            info, bases = relative
            return (dict(evidence="itanium_rtti", **info), bases), None
    code = _code_target(ea, parser.width, opd=parser.opd)
    if ea % parser.alignment or (
        code is None
        and not (
            read_pointer(ea - parser.width, parser.width)
            and _internal_null(ea, parser.width, opd=parser.opd)
        )
    ):
        return None, "No aligned table entry pointing to code or an external symbol"
    reasons = []
    for abi, decoder in parser.decoders:
        try:
            info, bases = decoder.table(ea)
            return (dict(evidence=abi + "_rtti", **info), bases), None
        except InvalidLayout as exc:
            reasons.append(str(exc))
    reason = " / ".join(reasons)
    if code is None:
        return None, reason
    if read_pointer(ea - parser.width, parser.width) == 0:
        for i in range(2, 258):
            prefix = ea - i * parser.width
            if prefix < ida_segment.getseg(ea).start_ea:
                break
            word = read_pointer(prefix, parser.width)
            if word is None:
                break
            name = ida_name.get_ea_name(prefix)
            if _symbol(name) in (
                ("itanium", "vtable_group"),
                ("itanium", "construction_vtable"),
            ):
                return (dict(evidence="itanium_symbol", symbol=name), []), reason
            if _code_target(
                prefix, parser.width, opd=parser.opd
            ) is not None or _symbol(name):
                break
    if _table_symbol(ea):
        return (
            dict(evidence="msvc_symbol", symbol=ida_name.get_ea_name(ea)),
            [],
        ), reason
    if (
        candidates
        and _function(ea, parser.width, parser.opd)
        and _function(ea + parser.width, parser.width, parser.opd)
        and next(_code_refs(ea), None) is not None
    ):
        return (dict(evidence="function_table_candidate"), []), reason
    return None, reason


_ABI_NUMBER = r"(?:0|n?[1-9][0-9]{0,18})"
_CALL_OFFSET = re.compile(rf"(?:h({_ABI_NUMBER})_|v({_ABI_NUMBER})_({_ABI_NUMBER})_)")


def _named_thunk(name, opd):
    """Itanium Tc encodes the receiver call-offset followed by the result call-offset."""
    raw = name.removeprefix(".").lstrip("_")
    if not raw.startswith(("ZTh", "ZTv", "ZTc")):
        return {}
    covariant = raw.startswith("ZTc")
    pos = 3 if covariant else 2
    fields = {}
    for fixed_key, virtual_key in (
        ("this_adjustment", "vcall_offset"),
        ("return_adjustment", "return_vbase_offset"),
    ):
        offset = _CALL_OFFSET.match(raw, pos)
        if not offset:
            return {}
        for key, number in (
            (fixed_key, offset[1] or offset[2]),
            (virtual_key, offset[3]),
        ):
            if number is not None:
                value = int(number.replace("n", "-"))
                if not -(1 << 63) <= value < 1 << 63:
                    return {}
                fields[key] = value
        pos = offset.end()
        if not covariant:
            break
    symbol = "_Z" + raw[pos:]
    demangled = ida_name.demangle_name(symbol, ida_name.MNG_LONG_FORM)
    if not demangled or "(" not in demangled:
        return {}
    fields.update(thunk=True, adjustment_evidence="itanium_symbol")
    for candidate in (symbol, "_" + symbol):
        impl = ida_name.get_name_ea(ida_idaapi.BADADDR, candidate)
        if impl == ida_idaapi.BADADDR:
            continue
        if opd:
            descriptor = opd.resolve(impl)
            if descriptor:
                impl = descriptor[0]
            elif ida_ida.inf_get_procname().lower() != "hppa":
                continue
        seg = ida_segment.getseg(impl)
        if seg and (
            seg.perm & ida_segment.SEGPERM_EXEC or seg.type == ida_segment.SEG_CODE
        ):
            if covariant:
                fields["implementation_target"] = hex(impl)
            else:
                fields["thunk_target"] = hex(impl)
            break
    return fields


def _slot_row(index, pos, target, pointer_ea=None, opd=None):
    func = ida_funcs.get_func(target)
    entry = func is not None and func.start_ea == target
    row = dict(
        index=index,
        ea=hex(pos),
        target=hex(target),
        name=ida_name.get_ea_name(target),
        function_start=entry,
    )
    if _arm32():
        encoded = read_pointer(pos if pointer_ea is None else pointer_ea, 4)
        row.update(
            raw_target=hex(encoded), instruction_set="thumb" if encoded & 1 else "arm"
        )
    ident = _symbol(row["name"])
    if ident:
        row["role"] = ident[1]
    thunk_name = row["name"]
    if opd:
        hppa = ida_ida.inf_get_procname().lower() == "hppa"
        raw = read_pointer(pos, 8 if ida_ida.inf_is_64bit() else 4)
        desc = opd.resolve(raw)
        if desc:
            if hppa:
                row.update(raw_target=hex(raw), function_descriptor=hex(raw - 2))
            else:
                row.update(function_descriptor=hex(raw))
                thunk_name = ida_name.get_ea_name(raw) or thunk_name.lstrip(".")
            row[opd.context_field] = hex(desc[1])
        else:
            row["role"] = row.get("role", "external")
    row.update(_named_thunk(thunk_name, opd))
    if entry and func.flags & ida_funcs.FUNC_THUNK:
        row["thunk"] = True
        dest = ida_funcs.calc_thunk_func_target(func)
        if isinstance(dest, tuple):
            dest = dest[0]
        if dest != ida_idaapi.BADADDR and dest is not None:
            descriptor = opd.resolve(dest) if opd else None
            row["thunk_target"] = hex(descriptor[0] if descriptor else dest)
    return row


def _details(ea, parser, info, bases, offset, limit, obj):
    end = offset + limit
    rows = []
    more_slots = False
    slot_base = int(info["first_slot"], 16) if "first_slot" in info else ea
    cfront = info.pop("cfront_slots", None)
    if cfront:
        if obj is not None:
            raise ValueError(
                "The Cfront table symbol carries no complete-object displacement"
            )
        for i, (pos, target, delta, method_index) in enumerate(
            cfront[offset:end], offset
        ):
            rows.append(
                dict(
                    _slot_row(i, pos, target, pos + parser.width),
                    this_adjustment=delta,
                    method_index=method_index,
                    pointer_ea=hex(pos + parser.width),
                )
            )
        more_slots = len(cfront) > end
    seg_end = ida_segment.getseg(ea).end_ea
    stride = info.get("slot_stride", parser.width)
    decode_thunks = info["evidence"] == "itanium_rtti" and (
        (parser.opd is not None and ida_ida.inf_get_procname().lower() == "ppc")
        or ida_ida.inf_get_procname().lower() == "riscv"
    )
    ia64_thunks = (
        parser.opd is not None and ida_ida.inf_get_procname().lower() == "ia64l"
    )
    sh_thunks = (
        info["evidence"] == "itanium_rtti" and ida_idp.ph_get_id() == ida_idp.PLFM_SH
    )
    if sh_thunks:
        from .cpp_sh import adjusting_entry as sh_adjusting_entry
    if ia64_thunks:
        from .cpp_ia64 import adjusting_entry as ia64_adjusting_entry
    if decode_thunks:
        from .cpp_adjusting_entry import adjusting_entry
    relative_to = ea if info.get("slot_encoding") == "relative32" else None
    tendra = info.get("slot_encoding") == "tendra_mptr"
    delta_size = {"gnu2_delta16": 2, "gnu2_delta32": 4, "tendra_mptr": 2}.get(
        info.get("slot_encoding"), 0
    )
    for i in range(0 if cfront else end + 1):
        pos = slot_base + i * stride
        if pos + stride > seg_end or (i and _table_symbol(pos)):
            break
        pointer_ea = pos + 2 * delta_size
        target = _code_target(
            pointer_ea,
            4 if relative_to is not None else parser.width,
            relative_to=relative_to,
            opd=parser.opd,
        )
        if delta_size:
            delta = read_pointer(pos, delta_size)
            # The next table may immediately follow the last slot in EGCS.
            if (
                delta is None
                or read_pointer(pos + delta_size, delta_size)
                != (0xFFFF if tendra else 0)
                or (not tendra and target and parser.gnu2.is_type_reference(target))
            ):
                break
        if target is None and (
            info["evidence"] not in ("itanium_rtti", "msvc_rtti")
            or not _internal_null(pos, stride, relative_to, parser.opd)
        ):
            break
        if i == end:
            more_slots = True
        elif i >= offset:
            if target is not None:
                row = _slot_row(i, pos, target, pointer_ea, parser.opd)
                if relative_to is not None:
                    row["relative_offset"] = target - ea
                if ia64_thunks and "function_descriptor" in row:
                    row.update(ia64_adjusting_entry(target))
                elif sh_thunks:
                    row.update(sh_adjusting_entry(target))
                elif decode_thunks:
                    row.update(
                        adjusting_entry(target, stride, ppc64=parser.opd is not None)
                    )
                if delta_size:
                    row.update(
                        pointer_ea=hex(pointer_ea),
                        this_adjustment=signed_word(delta, delta_size),
                    )
                rows.append(row)
            else:
                rows.append(
                    dict(
                        index=i,
                        ea=hex(pos),
                        target=None,
                        role="null_slot",
                        function_start=False,
                    )
                )
    base_page = [dict(b) for b in bases[offset:end]]
    if obj is not None:
        vfptr = obj + info.get("vfptr_offset", 0)
        if info.get("construction_displacement"):
            raise ValueError(
                "This Watcom construction vfptr needs a runtime displacement"
            )
        if info["evidence"] == "digital_mars_rtti":
            hits = {
                b["offset"] for b in bases if read_pointer(obj + b["offset"], 4) == ea
            }
            if len(hits) != 1:
                raise ValueError(
                    "This object does not identify a unique Digital Mars vfptr"
                )
            info["vfptr_offset"] = hits.pop()
            vfptr = obj + info["vfptr_offset"]
        if not bases or read_pointer(vfptr, parser.width) != ea:
            raise ValueError(
                "object_addr must point to a complete IDB object with this vfptr"
            )
        resolved = []
        for b in bases[:end]:
            if info["evidence"] == "itanium_rtti":
                parent = resolved[b["parent"]] if b["parent"] is not None else 0
                disp = b["offset"]
                if b["virtual"]:
                    vptr = read_pointer(obj + parent, parser.width)
                    value = read_pointer(vptr + disp, stride) if vptr else None
                    if value is None:
                        raise ValueError(
                            "Unavailable Itanium virtual-base displacement"
                        )
                    disp = signed_word(value, stride)
                resolved.append(parent + disp)
                if b["index"] >= offset:
                    base_page[b["index"] - offset]["object_offset"] = parent + disp
                continue
            if info["evidence"] in ("borland_rtti", "gnu2_rtti", "tendra_rtti"):
                parent = resolved[b["parent"]] if b["parent"] is not None else 0
                disp = parent + b["offset"]
                if b["virtual"]:
                    part = read_pointer(obj + disp, 4)
                    if (
                        part is None
                        or part < obj
                        or ("object_size" in info and part >= obj + info["object_size"])
                    ):
                        raise ValueError(
                            "Invalid virtual base pointer in the supplied object"
                        )
                    disp = part - obj
                resolved.append(disp)
                if b["index"] >= offset:
                    base_page[b["index"] - offset]["object_offset"] = disp
                continue
            if b["index"] < offset:
                continue
            b = base_page[b["index"] - offset]
            if info["evidence"] in ("digital_mars_rtti", "metrowerks_rtti"):
                b["object_offset"] = b["offset"]
                continue
            if info["evidence"] == "watcom_rtti":
                disp = b["offset"]
                if b["virtual"]:
                    vbptr = info["vbptr_offset"]
                    table = read_pointer(obj + vbptr, 4)
                    if not table:
                        raise ValueError("Unavailable Watcom virtual base table")
                    entry = table + b["vb_index"] * 4
                    disp += vbptr + read_record(entry, "i", 4)[0]
                    b.update(vbtable=hex(table), vbtable_entry=hex(entry))
                b["object_offset"] = disp
                continue
            disp = b["mdisp"]
            if b["pdisp"] >= 0:
                table = read_pointer(obj + b["pdisp"], parser.width)
                if not table:
                    raise ValueError("Unavailable vbptr in the supplied object")
                (delta,) = read_record(table + b["vdisp"], "i", 4)
                b.update(
                    vbtable=hex(table),
                    vbtable_entry=hex(table + b["vdisp"]),
                    vbtable_value=delta,
                )
                disp += b["pdisp"] + delta
            b["object_offset"] = disp
    refs = list(islice(_code_refs(ea), offset, end + 1))
    references = []
    for ref in refs[:limit]:
        func = ida_funcs.get_func(ref)
        references.append(
            dict(ea=hex(ref), function=hex(func.start_ea) if func else None)
        )
    return dict(
        address=hex(ea),
        **info,
        slots=rows,
        bases=base_page,
        base_count=len(bases),
        code_references=references,
        next_offset=end
        if more_slots or len(bases) > end or len(refs) > limit
        else None,
    )


_MS_SYMBOLS = (
    ("??_R0", "type_descriptor"),
    ("??_R1", "base_descriptor"),
    ("??_R2", "base_array"),
    ("??_R3", "class_hierarchy"),
    ("??_R4", "complete_object_locator"),
    ("??_7", "vftable"),
    ("??_8", "vbtable"),
    ("??_9", "virtual_call_thunk"),
    ("??_G", "scalar_deleting_destructor"),
    ("??_E", "vector_deleting_destructor"),
    ("??__E", "dynamic_initializer"),
    ("??__F", "atexit_destructor"),
    ("??0", "constructor"),
    ("??1", "destructor"),
    ("??2", "operator_new"),
    ("??3", "operator_delete"),
    ("??_U", "operator_new_array"),
    ("??_V", "operator_delete_array"),
)
_IT_SYMBOLS = (
    ("ZTV", "vtable_group"),
    ("ZTC", "construction_vtable"),
    ("ZTT", "vtt"),
    ("ZTI", "type_info"),
    ("ZTS", "type_name"),
    ("ZTh", "nonvirtual_thunk"),
    ("ZTv", "virtual_thunk"),
    ("ZTc", "covariant_return_thunk"),
    ("ZGV", "guard_variable"),
    ("Znwm", "operator_new"),
    ("Znwj", "operator_new"),
    ("Znam", "operator_new_array"),
    ("Znaj", "operator_new_array"),
    ("ZdlPv", "operator_delete"),
    ("ZdaPv", "operator_delete_array"),
)
_RUNTIME = {
    "purecall": "pure_virtual",
    "cxa_pure_virtual": "pure_virtual",
    "cxa_deleted_virtual": "deleted_virtual",
    "TCPPLUS_dynamic_cast": "dynamic_cast",
    "TCPPLUS_throw": "throw",
    "TCPPLUS_catch": "exception_match",
    "TCPPLUS_pure": "pure_virtual",
    "RTDynamicCast": "dynamic_cast",
    "dynamic_cast": "dynamic_cast",
    "RTtypeid": "typeid",
    "cxa_guard_acquire": "guard_acquire",
    "cxa_guard_release": "guard_release",
    "cxa_guard_abort": "guard_abort",
    "cxa_atexit": "atexit_registration",
    "aeabi_atexit": "atexit_registration",
    "atexit": "exit_callback_registration",
    "cxa_throw": "throw",
    "CxxThrowException": "throw",
}


def _symbol(name):
    if name.endswith(".cleanup") or ".__await_suspend_wrapper__" in name:
        helper = cpp_coroutine.auxiliary(name)
        if helper:
            return "itanium", helper["kind"]
    if name.endswith((".resume", ".actor", ".destroy")) and cpp_coroutine.group(name):
        return "itanium", "coroutine_destroy" if name.endswith(
            ".destroy"
        ) else "coroutine_resume"
    name = name.removeprefix(".").removeprefix("j_")
    raw = (
        name.removeprefix("__imp_").split("@@", 1)[0]
        if not name.startswith("?")
        else name
    )
    # MSVC embeds @@ in the mangled identifier. Import aliases retain the decorated name.
    if name.startswith("__imp_?"):
        raw = name[6:]
    if raw.startswith("__vtbl__"):
        return "cfront", "vtable_group"
    if raw.startswith("__ptbl_vec__"):
        return "cfront", "table_vector"
    if ida_ida.inf_is_be() and ida_ida.inf_get_procname().lower() == "ppc":
        for prefix, kind in (
            ("__vt__", "vtable_group"),
            ("__RTTI__", "type_descriptor"),
        ):
            if raw.startswith(prefix):
                return "metrowerks", kind
    legacy_name = gnu2_name(raw)
    for prefix, kind in (
        ("__vt_", "vtable_group"),
        ("__tf", "type_getter"),
        ("__ti", "type_storage"),
        ("TD.", "type_storage"),
    ):
        if legacy_name.startswith(prefix) and re.match(
            r"[0-9Qt]", legacy_name[len(prefix) :]
        ):
            return "gnu2", kind
    for prefix, kind in _MS_SYMBOLS:
        if raw.startswith(prefix):
            return "msvc", kind
    encoded = raw.lstrip("_")
    for prefix, kind in _IT_SYMBOLS:
        if encoded.startswith(prefix):
            return "itanium", kind
    if encoded.startswith("ZN"):
        match = re.search(r"([CD])[0123]E", encoded)
        if match:
            return "itanium", "constructor" if match[1] == "C" else "destructor"
    if encoded.startswith("GLOBAL__sub_I_"):
        return "itanium", "dynamic_initializer"
    runtime = _RUNTIME.get(encoded.split("@")[0])
    if runtime:
        return "runtime", runtime
    return None


def _symbol_row(ea, name, ident):
    return dict(
        address=hex(ea),
        evidence="symbol",
        abi=ident[0],
        kind=ident[1],
        symbol=name,
        demangled=ida_name.demangle_name(name, ida_name.MNG_SHORT_FORM) or name,
    )


def _tendra_symbol(parser, ea, name):
    if parser and parser.tendra:
        try:
            if name.startswith("__vt__"):
                parser.tendra.table(ea, _code_target)
                return "tendra", "vtable_group"
            if name.startswith("__ti__"):
                parser.tendra.header(ea, _code_target, None)
                return "tendra", "type_descriptor"
        except InvalidLayout:
            pass
    return None


def _symbol_page(start, count, limit, parser=None):
    # IDA's name-list index is sorted by address. Resume without walking all earlier names.
    lo, hi = 0, ida_name.get_nlist_size()
    total = hi
    while lo < hi:
        mid = (lo + hi) // 2
        if ida_name.get_nlist_ea(mid) < start:
            lo = mid + 1
        else:
            hi = mid
    found = []
    pe_width = cpp_coroutine_pe.width()
    i = lo
    while i < total and i - lo < count and len(found) < limit:
        name = ida_name.get_nlist_name(i)
        ea = ida_name.get_nlist_ea(i)
        ident = _tendra_symbol(parser, ea, name) or _symbol(name)
        if not ident and pe_width and (name.startswith("?") or "Coro$" in name):
            coroutine = cpp_coroutine_pe.function(ea, pe_width, discovery=True)
            if coroutine:
                ident = ("msvc", coroutine["kind"])
        if ident:
            found.append(_symbol_row(ida_name.get_nlist_ea(i), name, ident))
        i += 1
    return dict(
        symbols=found,
        scanned=i - lo,
        next_start="symbols:" + hex(ida_name.get_nlist_ea(i)) if i < total else None,
    )


def _symbol_detail(ea, parser, ident, offset, limit):
    name = ida_name.get_ea_name(ea)
    info = _symbol_row(ea, name, ident)
    kind = ident[1]
    w = parser.width
    if kind in (
        "coroutine_resume",
        "coroutine_destroy",
        "coroutine_cleanup",
        "coroutine_await_suspend_wrapper",
    ):
        info.update(cpp_coroutine.function(ea))
        return info
    if ident[0] == "itanium" and kind in (
        "nonvirtual_thunk",
        "virtual_thunk",
        "covariant_return_thunk",
    ):
        info.update(_named_thunk(name, parser.opd))
        return info
    if kind in ("atexit_registration", "exit_callback_registration"):
        refs = list(islice(idautils.CodeRefsTo(ea, False), offset, offset + limit + 1))
        info["code_references"] = []
        for ref in refs[:limit]:
            owner = ida_funcs.get_func(ref)
            info["code_references"].append(
                dict(ea=hex(ref), function=hex(owner.start_ea) if owner else None)
            )
        info["next_offset"] = offset + limit if len(refs) > limit else None
        return info
    if ident[0] == "tendra":
        if kind == "vtable_group":
            return info
        info.update(
            parser.tendra.type_detail(ea, offset, limit, _code_target),
            evidence="tendra_rtti",
        )
        return info
    if ident[0] == "metrowerks":
        if kind == "type_descriptor":
            rows = parser.metrowerks.hierarchy(ea)
            info.update(
                class_name=rows[0]["name"],
                bases=rows[offset : offset + limit],
                base_count=len(rows),
                next_offset=offset + limit if len(rows) > offset + limit else None,
            )
        return info
    if ident[0] in ("gnu2", "cfront"):
        return info
    if kind == "type_info":
        if ida_ida.inf_get_filetype() in (ida_ida.f_ELF, ida_ida.f_PE):
            from .cpp_member_pointer import probe

            member = probe(parser, ea)
            if member:
                return dict(info, **member)
        reader = parser.itanium
        try:
            name, raw, type_kind = reader.type_header(ea)
        except InvalidLayout:
            if not parser.relative:
                raise
            reader = parser.relative
            name, raw, type_kind = reader.type_header(ea)
        info.update(type_name=name, raw_name=raw, type_kind=type_kind)
        if type_kind not in ("class", "si", "vmi"):
            if type_kind in ("pointer", "pointer_to_member", "pbase"):
                pointee = read_pointer(ea + 3 * w, w)
                if not pointee:
                    raise InvalidLayout("Missing pointee type descriptor")
                info.update(
                    qualifier_flags=read_record(ea + 2 * w, "I", 4)[0],
                    pointee=hex(pointee),
                )
                if type_kind == "pointer_to_member":
                    owner = read_pointer(ea + 4 * w, w)
                    if not owner:
                        raise InvalidLayout("Missing member-pointer class descriptor")
                    info["owner_type_descriptor"] = hex(owner)

            return info
        bases = reader.hierarchy(ea)
        info.update(
            class_name=bases[0]["name"],
            bases=bases[offset : offset + limit],
            base_count=len(bases),
            next_offset=offset + limit if len(bases) > offset + limit else None,
        )
    elif kind == "type_descriptor":
        raw = read_cstring(ea + 2 * w)
        if not raw.startswith("."):
            raise InvalidLayout("Missing decorated MSVC type name")
        info["raw_name"] = raw
        if raw.startswith((".?AV", ".?AU")):
            info["class_name"], _ = parser.msvc.type_name(ea)
    elif kind == "base_descriptor":
        td, n, md, pd, vd, attrs = read_record(ea, "2I3iI", 24)
        td = parser.msvc.ref(td)
        info.update(
            class_name=parser.msvc.type_name(td)[0],
            type_descriptor=hex(td),
            descendants=n,
            mdisp=md,
            pdisp=pd,
            vdisp=vd,
            attributes=attrs,
        )
    elif kind == "complete_object_locator":
        details, bases = parser.msvc.locator(ea)
        info.update(
            **details,
            bases=bases[offset : offset + limit],
            base_count=len(bases),
            next_offset=offset + limit if len(bases) > offset + limit else None,
        )
    elif kind == "base_array":
        first = parser.msvc.ref(read_record(ea, "I", 4)[0])
        root, n = read_record(first, "2I", 8)
        bases = parser.msvc.base_array(ea, parser.msvc.ref(root), n + 1)
        info.update(
            bases=bases[offset : offset + limit],
            base_count=len(bases),
            next_offset=offset + limit if len(bases) > offset + limit else None,
        )
    elif kind == "class_hierarchy":
        array = parser.msvc.ref(read_record(ea + 12, "I", 4)[0])
        bcd = parser.msvc.ref(read_record(array, "I", 4)[0])
        td = parser.msvc.ref(read_record(bcd, "I", 4)[0])
        details, bases = parser.msvc.hierarchy(ea, td)
        info.update(
            **details,
            bases=bases[offset : offset + limit],
            base_count=len(bases),
            next_offset=offset + limit if len(bases) > offset + limit else None,
        )
    elif kind in ("vtable_group", "construction_vtable"):
        if parser.relative:
            for i in range(2, 258):
                point = ea + 4 * i
                if _symbol(ida_name.get_ea_name(point)) or not read_bytes(point, 4):
                    break
                if _relative_table(parser.relative, point):
                    info.update(address_point=hex(point), slot_encoding="relative32")
                    return info
        for i in range(2, 258):
            point = ea + w * i
            if _code_target(point, w, opd=parser.opd) is not None:
                info["address_point"] = hex(point)
                break
            if not read_bytes(point, w) or _symbol(ida_name.get_ea_name(point)):
                break
    elif kind == "type_name":
        info["raw_name"] = read_cstring(ea)
    elif kind == "vtt":
        entries = []
        for i in range(offset + limit + 1):
            pos = ea + i * w
            if i and _symbol(ida_name.get_ea_name(pos)):
                break
            target = read_pointer(pos, w)
            if not target:
                break
            try:
                meta, _ = parser.itanium.table(target)
            except InvalidLayout:
                if not parser.relative:
                    break
                try:
                    meta, _ = parser.relative.table(target)
                except InvalidLayout:
                    break
            if i >= offset:
                entries.append(
                    dict(
                        index=i,
                        address_point=hex(target),
                        class_name=meta["class_name"],
                    )
                )
        info.update(
            entries=entries[:limit],
            next_offset=offset + limit if len(entries) > limit else None,
        )
    elif kind == "vbtable":
        (first,) = read_record(ea, "i", 4)
        info["offset_to_owner"] = first
        # The symbol itself encodes no array length. Only read an IDB-defined array here.
        length = max(1, ida_bytes.get_item_size(ea) // 4)
        info.update(
            entries=[
                dict(index=i, displacement=read_record(ea + 4 * i, "i", 4)[0])
                for i in range(offset, min(length, offset + limit))
            ],
            defined_entries=length,
            next_offset=offset + limit if length > offset + limit else None,
        )
    return info


def _cpp_runtime(ea):
    if cpp_coroutine.supported():
        from .cpp_libcpp_eh import throw
        from .cpp_libcpp_guard import guard

        detail = guard(ea) or throw(ea)
        if detail:
            return detail
    if ida_ida.inf_get_filetype() == ida_ida.f_ELF:
        from .cpp_android_runtime import runtime

        return runtime(ea)
    if (
        ida_ida.inf_get_filetype() == ida_ida.f_PE
        and ida_ida.inf_is_64bit()
        and ida_ida.inf_get_procname().lower() == "metapc"
    ):
        from .cpp_libcpp_eh import throw

        return throw(ea, windows=True)
    if (
        ida_ida.inf_get_filetype() == ida_ida.f_PE
        and ida_ida.inf_is_32bit_exactly()
        and ida_ida.inf_get_procname().lower() == "metapc"
    ):
        from .cpp_libcpp_eh_x86 import throw

        return throw(ea)


def _function_evidence(ea, parser, offset, limit):
    if ida_ida.inf_get_procname().lower() == "hppa":
        from .cpp_hppa import function_evidence

        return function_evidence(ea, parser.opd, offset, limit)
    if ida_ida.inf_get_procname().lower() == "ia64l":
        from .cpp_ia64 import function_evidence

        return function_evidence(ea, parser, offset, limit)
    import ida_hexrays as hx
    from .api_decomp_scan import _address, _bare, _children, _number, _scale, _text

    desc = parser.opd.resolve(ea) if parser.opd else None
    func = ida_funcs.get_func(desc[0] if desc else ea)
    sh = ida_idp.ph_get_id() == ida_idp.PLFM_SH
    inferred = sh and func is None
    if inferred:
        from .cpp_sh import referenced_function

        func = referenced_function(ea)
    if not func and _arm32() and ida_ida.inf_get_filetype() == ida_ida.f_ELF:
        from .cpp_android_thumb import throw_sites

        sites = throw_sites(ea, parser, offset, limit)
        if sites:
            return sites
    if not func:
        return dict(
            recognized=False, address=hex(ea), reason="No function at this address"
        )
    requested = ea if desc else func.start_ea
    if parser.m68k or sh:
        if parser.m68k:
            from .cpp_m68k import dispatch
        else:
            from .cpp_sh import dispatch

        observations = dispatch(func, inferred=inferred) if sh else dispatch(func)
        ident = _symbol(ida_name.get_ea_name(requested) or "")
        return dict(
            address=hex(requested),
            recognized=True,
            role=ident[1] if ident else None,
            **({"function_bounds_evidence": "referenced_code"} if inferred else {}),
            observations=observations[offset : offset + limit],
            total=len(observations),
            next_offset=offset + limit if len(observations) > offset + limit else None,
        )
    if func.flags & ida_funcs.FUNC_THUNK:
        dest = ida_funcs.calc_thunk_func_target(func)
        if isinstance(dest, tuple):
            dest = dest[0]
        body = (
            ida_funcs.get_func(dest) if dest not in (None, ida_idaapi.BADADDR) else None
        )
        if body and body.start_ea == dest:
            func = body
    try:
        cf = hx.decompile(
            func.start_ea, None, hx.DECOMP_NO_CACHE | hx.DECOMP_GXREFS_NOUPD
        )
    except hx.DecompilationFailure as exc:
        return dict(recognized=False, address=hex(func.start_ea), reason=str(exc))
    if not cf:
        return dict(recognized=False, address=hex(ea), reason="Decompilation failed")
    cf.get_pseudocode()
    locals_ = cf.get_lvars()
    exprs = [item.cexpr for item in cf.treeitems if item.is_expr()]
    parents = {child.index: e for e in exprs for child in _children(e)}
    observations = []
    roots = set()
    for idx, var in enumerate(locals_):
        if var.is_arg_var and var.name == "this":
            roots.add(("local", idx))

    def event(expr, kind, **data):
        anchor = expr
        while anchor.ea == ida_idaapi.BADADDR and anchor.index in parents:
            anchor = parents[anchor.index]
        observations.append(
            dict(
                kind=kind,
                ea=hex(func.start_ea if anchor.ea == ida_idaapi.BADADDR else anchor.ea),
                expression=_text(expr, cf),
                **data,
            )
        )

    def storage(expr):
        if expr.op in (hx.cot_memptr, hx.cot_memref):
            base = _address(expr.x)
            return (
                (base[0], base[1] + expr.m)
                if base and not expr.x.type.is_union()
                else None
            )
        address = _address(expr.x if expr.op == hx.cot_ptr else expr)
        return address[:2] if address else None

    def receiver(root):
        return locals_[root[1]].name if root[0] == "local" else hex(root[1])

    def direct_call(expr):
        if expr.op != hx.cot_call:
            return None
        callee = _bare(expr.x)
        if callee.op != hx.cot_obj:
            return None
        name = ida_name.get_ea_name(callee.obj_ea)
        ident = _symbol(name)
        return (callee.obj_ea, name, ident[1] if ident else None)

    def fixed_argument(arg, code=False):
        # A global pointer expression loads its contents. Taking its address,
        # passing an array or passing a function entry gives a fixed address.
        expr = _bare(arg)
        address = None
        if expr.op == hx.cot_ref:
            obj = _bare(expr.x)
            if obj.op == hx.cot_obj:
                address = obj.obj_ea
        elif expr.op == hx.cot_obj:
            if expr.type.is_array() or (code and ida_funcs.get_func(expr.obj_ea)):
                address = expr.obj_ea
        elif expr.op == hx.cot_num:
            address = _number(expr)
        if not address:
            return address
        if code:
            if _arm32():
                address &= ~1
            fn = ida_funcs.get_func(address)
            return address if fn and fn.start_ea == address else None
        return address if ida_segment.getseg(address) else None

    def throw_type(arg):
        expr = _bare(arg)
        # A PE data import loads the external descriptor through its IAT slot.
        # Taking the slot's address supplies a different level of indirection.
        if expr.op == hx.cot_obj:
            imported = parser.itanium.pe_type_import(expr.obj_ea)
            if imported:
                return imported
        td = fixed_argument(expr)
        if td and not parser.itanium.pe_type_import(td):
            return parser.itanium.exception_type(td)
        return {}

    def local_throw_types(arg):
        # A compiler can merge throw sites through one type_info local. Report the
        # named assignments only when this argument is the local's sole read.
        nonlocal local_uses
        if local_uses is None:
            local_uses = {}
            for expr in exprs:
                if expr.op == hx.cot_var:
                    local_uses.setdefault(expr.v.idx, []).append(expr)
        candidates = {}
        for use in local_uses.get(arg.v.idx, ()):
            if use.index == arg.index:
                continue
            parent = parents.get(use.index)
            if not parent or parent.op != hx.cot_asg or parent.x.index != use.index:
                return []
            ty = throw_type(parent.y)
            if "type_name" not in ty:
                return []
            key = ty.get("type_descriptor") or ty["type_import_address"]
            candidates[key] = ty
            if len(candidates) > 8:
                return []
        return list(candidates.values())

    def runtime_args(call, name, role):
        api = (
            name.lstrip(".")
            .removeprefix("j_")
            .removeprefix("__imp_")
            .lstrip("_")
            .split("@")[0]
        )
        if api in ("TCPPLUS_dynamic_cast", "TCPPLUS_catch", "TCPPLUS_throw"):
            pos = 0 if role == "exception_match" else 1
            if not parser.tendra or len(call.a) <= pos:
                return {}
            td = fixed_argument(call.a[pos])
            if not td:
                return {}
            try:
                ty = parser.tendra.type_detail(td, 0, 1, _code_target)
            except InvalidLayout:
                return {}
            result = dict(
                abi="tendra",
                type_descriptor=hex(td),
                type_name=ty["type_name"],
                type_kind=ty["type_kind"],
            )
            if role == "throw" and len(call.a) == 3:
                dtor = fixed_argument(call.a[2], code=True)
                if dtor is not None:
                    result["destructor"] = hex(dtor) if dtor else None
            return result
        if role in ("dynamic_cast", "exception_match"):
            return {}
        if role == "throw":
            if api != "cxa_throw" or len(call.a) != 3:
                return {}
            arg = _bare(call.a[1])
            result = throw_type(arg)
            if (
                not result
                and arg.op == hx.cot_var
                and not locals_[arg.v.idx].is_arg_var
            ):
                candidates = local_throw_types(arg)
                if candidates:
                    result["type_candidates"] = candidates
            destructor = fixed_argument(call.a[2], code=True)
            if destructor is not None:
                result["destructor"] = hex(destructor) if destructor else None
            return result
        fields = (
            ("callback",)
            if role == "exit_callback_registration"
            else (
                ("object_address", "callback", "dso_handle")
                if api == "aeabi_atexit"
                else ("callback", "object_address", "dso_handle")
            )
        )
        result = dict(registration_api=api)
        for key, arg in zip(fields, call.a):
            address = fixed_argument(arg, code=key == "callback")
            if address is not None and (address or key != "callback"):
                result[key] = hex(address) if address else None
        if (
            api == "cxa_atexit"
            and result.get("callback")
            and result.get("object_address", 1) is None
            and ida_ida.inf_is_64bit()
            and ida_ida.inf_get_filetype() == ida_ida.f_ELF
            and ida_ida.inf_get_procname().lower() == "metapc"
        ):
            from .cpp_exit_callback import fixed_callback_call

            result.update(fixed_callback_call(int(result["callback"], 16)))
        return result

    def slot_offset(target):
        if target.op in (hx.cot_memref, hx.cot_memptr):
            return target.m
        loc = _bare(target.x)
        if target.op == hx.cot_idx:
            index = _number(target.y)
            return index * _scale(target.x.type) if index is not None else None
        if loc.op in (hx.cot_ptr, hx.cot_memref, hx.cot_memptr):
            return 0
        if loc.op in (hx.cot_add, hx.cot_sub) and _bare(loc.x).op in (
            hx.cot_ptr,
            hx.cot_memref,
            hx.cot_memptr,
        ):
            delta = _number(loc.y)
            if delta is not None:
                return delta * _scale(loc.x.type) * (-1 if loc.op == hx.cot_sub else 1)
        return None

    def relative_dispatch(target):
        # Both operands must use the same loaded address point. A plain callback array
        # only has one dereference and cannot establish this relative dispatch.
        for table, entry in ((target.x, target.y), (target.y, target.x)):
            if _scale(table.type) != 1:
                continue
            table, entry = _bare(table), _bare(entry)
            if (
                table.op not in (hx.cot_ptr, hx.cot_memptr, hx.cot_memref)
                or table.type.get_size() != parser.width
            ):
                continue
            if (
                entry.op not in (hx.cot_ptr, hx.cot_idx)
                or entry.type.get_size() != 4
                or not entry.type.is_signed()
            ):
                continue
            loc = _bare(entry.x)
            disp = slot_offset(entry)
            if entry.op == hx.cot_ptr and loc.op in (hx.cot_add, hx.cot_sub):
                loc = _bare(loc.x)
            if (
                loc.op != table.op
                or (loc.op in (hx.cot_memptr, hx.cot_memref) and loc.m != table.m)
                or loc.type.get_size() != parser.width
                or disp is None
                or disp < 0
                or disp % 4
            ):
                continue
            root = _address(table.x)
            if root and root == _address(loc.x):
                return disp
        return None

    static_runtime = {}
    matched = {}
    assigned = {}
    local_uses = None
    for e in exprs:
        if e.op != hx.cot_asg:
            continue
        left, right = _bare(e.x), _bare(e.y)
        if left.op == hx.cot_var:
            allocation = direct_call(right)
            if left.v.idx in assigned:
                assigned[left.v.idx] = None
            else:
                assigned[left.v.idx] = (
                    allocation
                    if allocation
                    and allocation[2] in ("operator_new", "operator_new_array")
                    else None
                )
        dest = storage(left)
        source = _address(right)
        if (
            not dest
            or not source
            or source[0][0] != "global"
            or left.op not in (hx.cot_ptr, hx.cot_memptr, hx.cot_memref)
        ):
            continue
        ap = source[0][1] + source[1]
        if ap not in matched:
            identified, _ = _identify(parser, ap, True)
            named = _symbol(ida_name.get_ea_name(ap))
            if identified:
                meta, _ = identified
                matched[ap] = dict(
                    kind="table_store",
                    evidence=meta["evidence"],
                    class_name=meta.get("class_name"),
                )
            elif named == ("msvc", "vbtable"):
                matched[ap] = dict(kind="vbtable_store", evidence="symbol")
            else:
                matched[ap] = None
        if matched[ap]:
            root, disp = dest
            roots.add(root)
            event(e, **matched[ap], table=hex(ap), receiver=receiver(root), offset=disp)
    for e in exprs:
        if e.op in (hx.cot_ptr, hx.cot_memptr, hx.cot_memref, hx.cot_idx):
            loc = storage(e)
            if loc and loc[0] in roots:
                event(
                    e,
                    "receiver_access",
                    receiver=receiver(loc[0]),
                    offset=loc[1],
                    width=e.type.get_size(),
                )
        if e.op != hx.cot_call:
            continue
        target = _bare(e.x)
        if target.op == hx.cot_obj:
            dest, name, role = direct_call(e)
            args = {}
            if len(e.a):
                first = _bare(e.a[0])
                arg = _address(first)
                if arg:
                    root, disp, by_ref = arg
                    args = dict(argument_base=receiver(root), argument_offset=disp)
                    if root[0] == "global" and by_ref:
                        args["storage"] = "static"
                    elif root[0] == "local":
                        var = locals_[root[1]]
                        if by_ref and var.is_stk_var():
                            args["storage"] = "stack"
                        elif assigned.get(root[1]):
                            args["storage"] = "new_result"
                    if not role and root in roots:
                        role = "receiver_call"
                    if not role and args.get("storage") == "new_result":
                        role = "call_on_new_result"
            if role is None:
                if dest not in static_runtime:
                    static_runtime[dest] = _cpp_runtime(dest)
                info = static_runtime[dest]
                if info:
                    role = info["kind"]
                    args.update({k: v for k, v in info.items() if k != "kind"})
                    if (
                        role.startswith("guard_")
                        and len(e.a) == 1
                        and (g := fixed_argument(e.a[0]))
                    ):
                        args["guard_address"] = hex(g)
            if role:
                if role in (
                    "atexit_registration",
                    "exit_callback_registration",
                    "throw",
                    "dynamic_cast",
                    "exception_match",
                ):
                    args.update(runtime_args(e, args.get("runtime_api", name), role))
                event(e, role, target=hex(dest), symbol=name, **args)
        elif parser.relative and target.op == hx.cot_add:
            disp = relative_dispatch(target)
            if disp is not None:
                event(
                    e,
                    "indirect_member_call",
                    slot_encoding="relative32",
                    slot_index=disp // 4,
                    slot_offset=disp,
                )
        elif target.op in (hx.cot_memptr, hx.cot_ptr, hx.cot_idx, hx.cot_memref):
            slot = target
            if parser.opd:
                # The outer dereference loads the entry word of the PowerPC descriptor.
                from .cpp_ppc64 import descriptor_call

                transfer = descriptor_call(
                    e.ea,
                    parser.width,
                    xcoff=ida_ida.inf_get_filetype() == ida_ida.f_COFF,
                )
                if transfer is None:
                    continue
                if "slot_index" in transfer:
                    event(
                        e,
                        "indirect_member_call",
                        target_expression=_text(target, cf),
                        **transfer,
                    )
                    continue
                if transfer["evidence"] == "xcoff_descriptor_call":
                    event(
                        e,
                        "indirect_call",
                        target_expression=_text(target, cf),
                        **transfer,
                    )
                    continue
                if target.op != hx.cot_ptr:
                    continue
                slot = _bare(target.x)
                if slot.op not in (
                    hx.cot_ptr,
                    hx.cot_idx,
                    hx.cot_memptr,
                    hx.cot_memref,
                ):
                    continue
                if (
                    slot.op in (hx.cot_memptr, hx.cot_memref)
                    and _bare(slot.x).op == hx.cot_var
                ):
                    continue
            disp = slot_offset(slot)
            if parser.opd and disp is None:
                continue
            args = {}
            if disp is not None and disp >= 0 and disp % parser.width == 0:
                args = dict(slot_index=disp // parser.width, slot_offset=disp)
            event(
                e, "indirect_member_call", target_expression=_text(target, cf), **args
            )
    if (
        ida_ida.inf_get_filetype() == ida_ida.f_PE
        and ida_ida.inf_get_procname().lower() == "metapc"
    ):
        # A statically linked throw helper can remain unnamed. The reference
        # and validated native ThrowInfo are sufficient evidence on their own.
        from .cpp_msvc_throw import references

        observations.extend(references(parser, func.start_ea))
    coroutine = cpp_coroutine.function(requested)
    ident = _symbol(ida_funcs.get_func_name(func.start_ea))
    return dict(
        address=hex(requested),
        **(
            {"analyzed_address": hex(func.start_ea)}
            if func.start_ea != requested
            else {}
        ),
        recognized=True,
        role=coroutine["kind"] if coroutine else (ident[1] if ident else None),
        **({"coroutine": coroutine} if coroutine else {}),
        observations=observations[offset : offset + limit],
        total=len(observations),
        next_offset=offset + limit if len(observations) > offset + limit else None,
    )


@tool
@idasync
def cpp_evidence(
    addr: Annotated[
        str,
        "Table address point, ABI symbol, function entry, unwind record/covered instruction, or Microsoft ThrowInfo address. Cfront, GNU 2, TenDRA and Metrowerks use the table header. Omit for discovery.",
    ] = "",
    start: Annotated[str, "Inclusive discovery cursor from next_start"] = "",
    count: Annotated[
        int,
        "Discovery budget per page (1..16384 aligned table or member-pointer RTTI positions, names, DOS store targets or unwind records)",
    ] = 4096,
    limit: Annotated[int, "Maximum rows per result list (1..100)"] = 20,
    offset: Annotated[int, "First row in each detail list for an exact address"] = 0,
    include_candidates: Annotated[
        bool,
        "Include RTTI-free function arrays and instruction-based x86-64 ELF coroutine candidates",
    ] = False,
    scope: Annotated[
        str,
        "auto (tables, symbols, then unwind records), tables, symbols, member_pointers (Itanium member-pointer RTTI in ELF or x86/x64 PE, or Microsoft member-pointer ThrowInfo in x86/x64 PE), function (requires addr), unwind (AArch32 or TI C6000 ELF, x64 PE, or x86 PE FuncInfo/handler/function), or throw (exact x86, x64 or IA-64 PE ThrowInfo)",
    ] = "auto",
    object_addr: Annotated[
        str,
        "Optional complete object for virtual-base displacements, or owner subobject for a stored member pointer",
    ] = "",
    member_value: Annotated[
        str,
        "Address of a stored member pointer. For Itanium ELF or x86/x64 PE, set addr to its member-pointer RTTI and optionally supply object_addr. For Microsoft x86/x64 PE, use scope=throw and set addr to the member pointer's ThrowInfo (also accepted in auto or member_pointers scope).",
    ] = "",
    member_null: Annotated[
        str,
        "Optional address of a known null data-member pointer of the same type in x86/x64 PE. Disambiguates compact zero or minus-one offsets.",
    ] = "",
) -> dict:
    """Inspect C++ vtables, RTTI, bases, thunks and method slots for Microsoft, Itanium, GNU 2, Cfront, Watcom, Borland, Digital Mars and Metrowerks PowerPC. TenDRA i386 ELF tables expose a class descriptor, base access, virtual-base links and signed method receiver adjustments, including in stripped binaries. TenDRA type descriptors expose qualified subtypes, array bounds and C or C++ function parameters. member_value decodes TenDRA field offsets and direct or virtual methods. Named TenDRA runtime calls expose the class used for a dynamic cast, throw or catch and the destructor passed to a throw. GNU 2 x86 ELF, Motorola 680x0 ELF, SuperH ELF and DJGPP COFF slots include thunk pointers or per-method this adjustments. MinGW GCC 2.95 PE32 also supports padded 16-byte huge-object records. GCC 2.7 descriptors expose their startup initializer. Optimized GNU 2 bases can expose an inlined initializer call instead of a standalone getter. Motorola 680x0 ELF supports two-byte-aligned tables, call and tail-jump dispatch, and a fast_path_target when a slot is compared with a directly branched-to override. Clang x86-64, AArch64 and RISC-V ELF64 relative vtables expose relative32 slots, signed offsets and RTTI proxies. SuperH ELF32 function queries trace register-indirect calls and tail jumps from first-argument vtables and callback fields, including the delay slot. Fixed and vcall thunks expose the receiver adjustment and tail target from instructions. GNU 2 getters use register and delay-slot arguments to validate class RTTI initializers. PA-RISC ELF32 slots expose the tagged pointer, procedure label, executable entry and global pointer. Function scope recognizes GNU indirect-call helpers and their virtual slots. Windows IA-64 PE32+ slots expose the function_descriptor, code target and global_pointer. Function scope traces entry and gp loads to the same descriptor and reports virtual-style slot offsets. Single-bundle IA-64 receiver thunks expose the signed adjustment and tail-branch target. Clang AIX XCOFF32/64 slots expose relocated function_descriptor, toc and code target. A descriptor callback loaded directly from the first argument reports descriptor_field_offset. PowerPC64 ELFv1 slots expose the .opd function_descriptor, toc and code target, including instruction-based receiver and null-preserving return adjustments. Itanium covariant thunk symbols encode separate this_adjustment and return_adjustment values, optional vcall_offset and return_vbase_offset, and an implementation_target when resolvable. RISC-V ELF64 slots identify fixed and virtual this adjustments and thunk destinations from instructions, including stripped binaries. Linked TI C6000 ELF exposes Itanium RTTI, method slots and C6000 exception scopes, catch types and landing pads. ARM/Thumb slots include the stored pointer and code address. AArch32 ELF unwind decodes EHABI scopes and GNU catch tables. Windows unwind decodes x86 FuncInfo catch and cleanup maps and x64 PE FH3/FH4 handlers, cleanups and instruction states. Windows x86, x64 and IA-64 ThrowInfo exposes catchable types, copy routines and the destructor. IA-64 copy and destructor entries include their function descriptor addresses. On x86 and x64 PE with imported MSVC or clang-cl frame types, function and symbol queries link coroutine entries using the two header stores. Auto scope also reads a captured PE frame. On x86-64 ELF, function scope links named C++20 coroutine ramp, resume and destroy entries. Symbol and function queries also identify LLVM cleanup entries and initial, user and final await-suspend wrappers from owner references. Auto scope recognizes a mapped frame header that matches these entries, including a null resume pointer after completion. With include_candidates, exact function and mapped frame queries can report stripped x86-64 ELF coroutine candidates from allocation, paired header stores, state-dependent completion and destruction instructions. The candidate reports allocation_size, completion_store and destroy_evidence, including inlined cleanup. On x86-64 ELF, a validated static libc++ allocation retry loop and bounded delete thunks can report allocation_evidence=libcpp_malloc_retry and destroy_evidence=sized_delete_to_free. In x86/x64 PE, member_pointers also recognizes Itanium RTTI emitted by MinGW and resolves stored data and function pointers. Relative virtual dispatch can use a typed vfptr member. For x86-64 ELF relative-vtable code linked with pointer-width libc++abi tables, member-pointer RTTI can be identified from the native table and its metaclass. A stack-spilled ELF factory can also report allocation_call, resume_store, destroy_store, return_loads, state_offset, self_pointer_offset and destroy_call. Function scope reports table stores, dispatch, static destructor registrations and resolved __cxa_throw types or candidates. On Android x86, x86-64, ARMv7 Thumb and AArch64, android_ndk_runtime_match requires an Android ELF identification note and matches static NDK r30 helper code after masking linker relocation fields. Throw matches also validate the linked primary initializer. A called Thumb prologue without an IDA function may report called_thumb_throw_paths when all inspected paths end at a matched throw. In x86/x64 PE, an imported Itanium exception type reports type_import_address and import_module; a static LLVM-MinGW throw can report the primary initializer and libunwind handoff. On x86-64 ELF, callers and exact symbol queries can identify stripped static libc++abi local guards by first-byte access, diagnostics and pthread calls, and primary throws by exception-header initialization and the unwind handoff. For a small x86-64 ELF exit callback that calls one function on a fixed object, callback_callee and callback_object identify the inner call. Set include_candidates for DOS near/far tables. Call analysis_wait first. Follow next_start even on empty pages and next_offset for details. Symbol-only and candidate evidence carry no confirmed class layout."""
    if member_null and (not member_value or ida_ida.inf_get_filetype() != ida_ida.f_PE):
        raise ValueError("member_null requires a stored PE data-member pointer")
    if member_value and (
        not addr
        or start
        or offset
        or not (
            ida_ida.inf_get_filetype() == ida_ida.f_ELF
            and scope in ("auto", "symbols", "member_pointers")
            or ida_ida.inf_get_filetype() == ida_ida.f_PE
            and ida_ida.inf_get_procname().lower() == "metapc"
            and scope in ("throw", "member_pointers", "auto")
        )
    ):
        raise ValueError(
            "member_value requires exact member-pointer RTTI in ELF or x86/x64 PE, or a Microsoft member-pointer ThrowInfo"
        )
    if not 1 <= count <= 16384 or not 1 <= limit <= 100 or not 0 <= offset <= 65536:
        raise ValueError("Expected count 1..16384, limit 1..100 and offset 0..65536")
    if ida_ida.inf_is_16bit() and ida_ida.inf_get_procname() == "metapc":
        from .cpp_dos import table_stores, table_detail

        if (
            scope not in ("auto", "tables", "symbols", "function")
            or (addr and start)
            or ((offset or object_addr) and not addr)
        ):
            raise ValueError("Invalid 16-bit query scope, address or cursor")
        if scope == "function" or object_addr:
            raise ValueError(
                "16-bit small-model queries support near-table candidates and named symbols"
            )
        if scope == "symbols" or start.startswith("symbols:"):
            if scope == "tables":
                raise ValueError("Symbol cursor used for a table scan")
            if addr:
                ea = parse_address(addr)
                sym = ida_name.get_ea_name(ea)
                ident = _symbol(sym)
                return (
                    dict(recognized=True, **_symbol_row(ea, sym, ident))
                    if ident
                    else dict(recognized=False, address=hex(ea))
                )
            return _symbol_page(
                parse_address(start.removeprefix("symbols:")) if start else 0,
                count,
                limit,
            )
        stores, code = table_stores() if include_candidates else ({}, {})
        if addr:
            ea = parse_address(addr)
            entry = table_detail(ea, stores, code, offset, limit)
            return (
                dict(recognized=True, **entry)
                if entry
                else dict(
                    recognized=False,
                    address=hex(ea),
                    reason="No supported DOS table candidate. Use include_candidates for RTTI-free tables.",
                )
            )
        cursor = parse_address(start) if start else 0
        tables = []
        scanned = 0
        for ea in sorted(stores):
            if ea < cursor:
                continue
            if len(tables) == limit or scanned == count:
                return dict(tables=tables, scanned=scanned, next_start=hex(ea))
            scanned += 1
            detail = table_detail(ea, stores, code, 0, 2)
            if detail:
                tables.append(dict(address=hex(ea), evidence=detail["evidence"]))
        return dict(
            tables=tables,
            scanned=scanned,
            next_start="symbols:0x0" if scope == "auto" else None,
        )
    proc = ida_ida.inf_get_procname().lower()
    opd = None
    if ida_idp.ph_get_id() == ida_idp.PLFM_68K:
        supported = (
            ida_ida.inf_is_be()
            and ida_ida.inf_is_32bit_exactly()
            and ida_ida.inf_get_filetype() == ida_ida.f_ELF
        )
    elif ida_idp.ph_get_id() == ida_idp.PLFM_SH:
        from .cpp_sh import supported_database

        supported = supported_database()
    elif proc == "hppa":
        from .cpp_hppa import ProcedureLabels

        if (
            ida_ida.inf_get_filetype() == ida_ida.f_ELF
            and ida_ida.inf_is_be()
            and ida_ida.inf_is_32bit_exactly()
        ):
            opd = ProcedureLabels.from_elf()
        supported = opd is not None
    elif proc == "ia64l":
        if (
            ida_ida.inf_get_filetype() == ida_ida.f_PE
            and ida_ida.inf_is_64bit()
            and not ida_ida.inf_is_be()
        ):
            from .cpp_ia64 import FunctionDescriptors

            opd = FunctionDescriptors.from_pe()
        supported = opd is not None
    elif proc == "riscv":
        supported = (
            ida_ida.inf_is_64bit()
            and not ida_ida.inf_is_be()
            and ida_ida.inf_get_filetype() == ida_ida.f_ELF
        )
    elif proc in ("mipsb", "mipsl", "tms320c6"):
        supported = (
            ida_ida.inf_is_32bit_exactly()
            and ida_ida.inf_get_filetype() == ida_ida.f_ELF
        )
    elif ida_ida.inf_is_be():
        supported = proc == "ppc" and ida_ida.inf_is_32bit_exactly()
        filetype = ida_ida.inf_get_filetype()
        if proc == "ppc" and (
            (ida_ida.inf_is_64bit() and filetype == ida_ida.f_ELF)
            or (
                filetype == ida_ida.f_COFF
                and "XCOFF" in ida_loader.get_file_type_name()
            )
        ):
            from .cpp_ppc64 import powerpc_descriptors

            opd = powerpc_descriptors()
            supported = opd is not None
    else:
        supported = (
            proc == "metapc"
            and (ida_ida.inf_is_32bit_exactly() or ida_ida.inf_is_64bit())
            or _arm32()
            or proc in ("arm", "ppcl")
            and ida_ida.inf_is_64bit()
        )
    if not supported:
        return {
            "error": "Supported databases are x86, x86-64, little-endian AArch32, AArch64, little-endian RISC-V ELF64, MIPS32 ELF in either byte order, big-endian Motorola 680x0 ELF32, SuperH ELF32 in either byte order with direct function pointers, TI C6000 ELF in either byte order, PowerPC64 ELFv2, big-endian PowerPC64 ELFv1 with .opd, AIX PowerPC XCOFF32/64 with TOC and fixups, big-endian PowerPC32, PA-RISC ELF32 with procedure labels, and Windows IA-64 PE32+ with a Global Ptr directory"
        }
    width = 8 if ida_ida.inf_is_64bit() else 4
    parser = TableParser(width, opd)
    pe_members = proc == "metapc" and ida_ida.inf_get_filetype() == ida_ida.f_PE
    elf = ida_ida.inf_get_filetype() == ida_ida.f_ELF
    if elf or pe_members:
        from .cpp_member_pointer import probe as probe_member
    if member_value and scope != "throw":
        from .cpp_member_pointer import describe, stored_value

        ea = parse_address(addr)
        try:
            info = describe(parser, ea)
        except InvalidLayout as exc:
            if not pe_members:
                return dict(recognized=False, address=hex(ea), reason=str(exc))
            # PE also carries Microsoft ThrowInfo. Its own parser validates it.
            scope = "throw"
        else:
            if member_null:
                raise ValueError(
                    "member_null applies to Microsoft data-member pointers"
                )
            try:
                value = stored_value(
                    parser,
                    info,
                    parse_address(member_value),
                    parse_address(object_addr) if object_addr else None,
                )
            except InvalidLayout as exc:
                return dict(recognized=False, address=hex(ea), reason=str(exc))
            return dict(
                recognized=True,
                address=hex(ea),
                kind="type_info",
                **{"abi": "itanium", **info},
                value=value,
            )
    unwind = None
    if _arm32() and ida_ida.inf_get_filetype() == ida_ida.f_ELF:
        from . import cpp_arm_eh as unwind
    elif proc == "tms320c6":
        from . import cpp_ti_eh as unwind
    elif proc == "metapc" and width == 8 and ida_ida.inf_get_filetype() == ida_ida.f_PE:
        from . import cpp_win_eh as unwind
    elif proc == "metapc" and width == 4 and ida_ida.inf_get_filetype() == ida_ida.f_PE:
        from . import cpp_x86_eh as unwind
    if scope == "throw":
        if not (
            proc in ("metapc", "ia64l")
            and ida_ida.inf_get_filetype() == ida_ida.f_PE
            and addr
            and not start
            and (not object_addr or member_value)
        ):
            raise ValueError(
                "ThrowInfo inspection requires an exact address in an x86, x64 or IA-64 PE"
            )
        from .cpp_msvc_throw import detail

        ea = parse_address(addr)
        try:
            row = detail(parser, ea, offset, limit)
            if member_value:
                from .cpp_msvc_member import stored_value

                row["value"] = stored_value(
                    parser,
                    row["catchable_types"][0],
                    parse_address(member_value),
                    parse_address(object_addr) if object_addr else None,
                    parse_address(member_null) if member_null else None,
                )
            return dict(recognized=True, **row)
        except InvalidLayout as exc:
            return dict(recognized=False, address=hex(ea), reason=str(exc))
    if pe_members:
        from .cpp_msvc_member import probe_throw
    if scope == "member_pointers" and (
        not (elf or pe_members) or object_addr or offset
    ):
        raise ValueError(
            "Member-pointer discovery requires ELF or x86/x64 PE and accepts no object or row offset"
        )
    if scope not in (
        "auto",
        "tables",
        "symbols",
        "function",
        "unwind",
        "member_pointers",
    ):
        raise ValueError("Unknown scope")
    automatic = scope == "auto"
    if scope == "unwind" or start.startswith("unwind:"):
        if unwind is None or scope not in ("auto", "unwind"):
            raise ValueError(
                "Unwind queries require AArch32 ELF, TI C6000 ELF or x86/x64 PE and a compatible scope"
            )
        if (
            (addr and start)
            or object_addr
            or (offset and not addr)
            or start.startswith("symbols:")
        ):
            raise ValueError("Invalid address, object or cursor for an unwind query")
        cursor = start.removeprefix("unwind:")
        return unwind.evidence(
            parser,
            parse_address(addr) if addr else None,
            parse_address(cursor) if cursor else 0,
            count,
            limit,
            offset,
        )
    if addr:
        if start:
            raise ValueError("start only applies to discovery")
        ea = parse_address(addr)
        if scope == "function":
            result = _function_evidence(ea, parser, offset, limit)
            if include_candidates and not result.get("role"):
                candidate = cpp_coroutine.instruction_candidate(ea)
                if candidate:
                    if not result.get("recognized") or result.get("address") != hex(ea):
                        result = dict(
                            address=hex(ea),
                            recognized=True,
                            observations=[],
                            total=0,
                            next_offset=None,
                        )
                    result.update(role=candidate["kind"], coroutine=candidate)
            return result
        if (
            automatic
            and not object_addr
            and not ida_bytes.is_code(ida_bytes.get_flags(ea))
        ):
            frame = cpp_coroutine.frame(ea, include_candidates)
            if frame:
                return dict(address=hex(ea), recognized=True, **frame)
        if pe_members and scope in ("auto", "member_pointers"):
            info = probe_throw(parser, ea)
            if info:
                return dict(recognized=True, **info)
        if (elf or pe_members) and scope in ("auto", "tables", "member_pointers"):
            info = probe_member(parser, ea)
            if info:
                if scope == "tables":
                    return dict(
                        recognized=False,
                        address=hex(ea),
                        reason="Address holds a member-pointer type descriptor",
                    )
                symbol = ida_name.get_ea_name(ea)
                fields = (
                    _symbol_row(ea, symbol, ("itanium", "type_info"))
                    if _symbol(symbol) == ("itanium", "type_info")
                    else {}
                )
                abi = info.get("abi", "itanium")
                fields.update(
                    info,
                    address=hex(ea),
                    evidence=abi + "_rtti",
                    abi=abi,
                    kind="type_info",
                )
                return dict(recognized=True, **fields)
            if scope == "member_pointers":
                return dict(
                    recognized=False,
                    address=hex(ea),
                    reason="No validated member-pointer RTTI",
                )
        identified, reason = (
            _identify(parser, ea, include_candidates)
            if scope != "symbols"
            else (None, "No recognized C++ symbol")
        )
        if not identified and scope != "tables":
            name = ida_name.get_ea_name(ea)
            ident = _tendra_symbol(parser, ea, name) or _symbol(name)
            if not ident and (runtime := _cpp_runtime(ea)):
                row = _symbol_detail(
                    ea, parser, ("itanium", runtime["kind"]), offset, limit
                )
                row.update(runtime, evidence=runtime["runtime_evidence"])
                return dict(recognized=True, **row)
            if not ident and (pe_width := cpp_coroutine_pe.width()):
                coroutine = cpp_coroutine_pe.function(ea, pe_width)
                if coroutine:
                    row = _symbol_row(ea, name, ("msvc", coroutine["kind"]))
                    return dict(recognized=True, **(row | coroutine))
            if automatic and parser.tendra and read_pointer(ea, 4) in range(14):
                try:
                    parser.tendra.header(ea, _code_target, None)
                    ident = ("tendra", "type_descriptor")
                except InvalidLayout:
                    pass
            if ident:
                try:
                    return dict(
                        recognized=True,
                        **_symbol_detail(ea, parser, ident, offset, limit),
                    )
                except InvalidLayout as exc:
                    return dict(recognized=False, address=hex(ea), reason=str(exc))
        if not identified and automatic and unwind and unwind.is_index_address(ea):
            return unwind.evidence(parser, ea, 0, count, limit, offset)
        if not identified:
            return dict(address=hex(ea), recognized=False, reason=reason)
        info, bases = identified
        return dict(
            recognized=True,
            **_details(
                ea,
                parser,
                info,
                bases,
                offset,
                limit,
                parse_address(object_addr) if object_addr else None,
            ),
        )
    if offset or object_addr:
        raise ValueError("offset and object_addr require addr")
    if scope == "function":
        raise ValueError("Function inspection requires addr")
    if start.startswith("symbols:"):
        if scope in ("tables", "member_pointers"):
            raise ValueError("Symbol cursor used for a data scan")
        scope, start = "symbols", start[8:]
    cursor = parse_address(start) if start else 0
    if scope == "symbols":
        page = _symbol_page(cursor, count, limit, parser)
        if automatic and unwind and page["next_start"] is None:
            page["next_start"] = "unwind:0x0"
        return page
    members = scope == "member_pointers"
    collection = "member_pointers" if members else "tables"
    rows = []
    scanned = 0
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if seg.end_ea <= cursor or seg.type not in (
            ida_segment.SEG_DATA,
            ida_segment.SEG_BSS,
            ida_segment.SEG_CODE,
        ):
            continue
        alignment = (
            4 if parser.relative or (pe_members and members) else parser.alignment
        )
        first = (max(cursor, seg.start_ea) + alignment - 1) // alignment * alignment
        # LX and LE loaders place initialized RTTI at the beginning of a BSS segment.
        last = seg.end_ea
        if seg.type == ida_segment.SEG_BSS:
            initialized = ida_bytes.prev_inited(seg.end_ea, seg.start_ea)
            if initialized == ida_idaapi.BADADDR:
                continue
            last = initialized + 1
        for ea in range(first, last - alignment + 1, alignment):
            if scanned == count or len(rows) == limit:
                return {collection: rows, "scanned": scanned, "next_start": hex(ea)}
            scanned += 1
            if seg.type == ida_segment.SEG_CODE and ida_bytes.is_code(
                ida_bytes.get_flags(ea)
            ):
                continue
            if members and pe_members:
                info = probe_throw(parser, ea)
                if info:
                    rows.append(info)
                    continue
            if members:
                info = probe_member(parser, ea)
                if info:
                    rows.append(
                        dict(
                            address=hex(ea),
                            type_name=info["type_name"],
                            owner_type=info["owner_type"],
                            pointee_kind=info["pointee_kind"],
                        )
                    )
                continue
            identified, _ = _identify(parser, ea, include_candidates)
            if identified and not ((elf or pe_members) and probe_member(parser, ea)):
                info, bases = identified
                row = dict(address=hex(ea), evidence=info["evidence"])
                for key in ("class_name", "vfptr_offset", "slot_encoding", "symbol"):
                    if key in info:
                        row[key] = info[key]
                if bases:
                    row["base_count"] = len(bases)
                rows.append(row)
    return {
        collection: rows,
        "scanned": scanned,
        "next_start": "symbols:0x0" if scope == "auto" else None,
    }
