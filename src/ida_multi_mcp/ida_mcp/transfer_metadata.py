"""Transfer reviewed type and variable metadata between independently loaded IDBs."""
import hashlib
import re
from collections import defaultdict
from contextlib import ExitStack

import ida_bytes
import ida_funcs
import ida_name
import ida_nalt
import ida_segment
import ida_typeinf as ti
import idaapi
import idautils
import idc

from .api_modify import _rename_local
from .api_types import _apply_global_tinfo, _set_local_type
from .utils import decompile_checked, has_subscript_in_name, local_id, parse_address


_PLACEHOLDER = re.compile(r"(?:[av]\d+|(?:arg|var|field|local|reg)_[0-9a-f]+|v\d+_\d+)", re.I)
_IDENT = re.compile(r"[A-Za-z_$][\w$]*(?:::[A-Za-z_$][\w$]*)*")


def _layout(tif):
    shape = [tif._print("", ti.PRTYPE_DEF), tif.get_size(), tif.get_alignment()]
    if tif.is_udt():
        shape.append([(m.name, m.offset, m.size) for m in tif.iter_udt()])
    return hashlib.sha256(repr(shape).encode("utf-8")).hexdigest()


def _library(header, stack):
    if any(line.lstrip().startswith("#") and not re.fullmatch(r"\s*#\s*pragma\s+pack\s*\([\w,\s]*\)\s*", line)
           for line in header.splitlines()):
        raise ValueError("Unsupported directive in type definitions")
    lib = ti.new_til("mcp_transfer", "")
    stack.callback(ti.free_til, lib)
    if not ti.enable_numbered_types(lib, True) or ti.parse_decls(lib, header, None, ti.HTI_DCL):
        raise ValueError("Could not parse type definitions in a private type library")
    return lib


def _type_bundle(names, declarations, stack):
    roots = set(names)
    for declaration in declarations:
        roots.update(n for n in _IDENT.findall(declaration) if ti.get_type_ordinal(None, n) > 0)
    if not roots:
        return {}
    ordinals = []
    for name in sorted(roots):
        ordinal = ti.get_type_ordinal(None, name)
        if not ordinal:
            raise ValueError(f"No local type definition for {name}")
        ordinals.append(str(ordinal))
    header = idc.print_decls(",".join(ordinals), idc.PDF_INCL_DEPS | idc.PDF_DEF_FWD)
    lib = _library(header, stack)
    shapes = {}
    for typ in lib.numbered_types():
        name = typ.get_type_name()
        src = ti.get_idati().get_named_type(name)
        if not src or _layout(src) != _layout(typ):
            raise ValueError(f"Declaration round-trip changed the layout of {name}")
        shapes[name] = _layout(src)
    if not roots <= shapes.keys():
        raise ValueError("Incomplete export of local types")
    return {"header": header, "shapes": shapes}


def _merge_types(bundle, apply, stack):
    if not bundle:
        return {}, None
    lib = _library(bundle["header"], stack)
    types = {v.get_type_name(): v for v in lib.numbered_types()}
    if {n: _layout(v) for n, v in types.items()} != bundle["shapes"]:
        raise ValueError("Destination ABI or type definition differs from source")
    statuses = {}
    dest = ti.get_idati()
    for name, typ in types.items():
        existing = dest.get_named_type(name)
        statuses[name] = ("pending" if not existing else
                          "unchanged" if _layout(existing) == _layout(typ) else "conflict")
    if apply and "conflict" not in statuses.values():
        missing = [name for name, state in statuses.items() if state == "pending"]
        if missing:
            # Import by declaration in the destination namespace: TIL ordinals
            # belong to their original library, even when both use ordinal #1.
            class Sink(ti.text_sink_t):
                def __init__(self):
                    super().__init__()
                    self.lines = []

                def _print(self, line):
                    self.lines.append(line)
                    return 0

            sink = Sink()
            ordinals = [types[name].get_ordinal() for name in missing]
            ti.print_decls(sink, lib, ordinals, idc.PDF_DEF_FWD)
            errors = ti.parse_decls(None, "".join(sink.lines), None, ti.HTI_DCL)
            if errors or any(not dest.get_named_type(n) or
                             _layout(dest.get_named_type(n)) != _layout(types[n]) for n in missing):
                for name in reversed(missing):
                    ordinal = ti.get_type_ordinal(None, name)
                    if ordinal:
                        ti.del_numbered_type(None, ordinal)
                raise ValueError("Destination could not reproduce named type definitions")
            statuses.update(dict.fromkeys(missing, "applied"))
    return statuses, lib


def _type_at(ea):
    tif = ti.tinfo_t()
    if ida_nalt.get_tinfo(tif, ea) and not (ida_nalt.is_type_guessed_by_ida(ea)
                                             or ida_nalt.is_type_guessed_by_hexrays(ea)):
        return tif
    return None


def _decl(tif):
    return tif._print("__mcp_value", ti.PRTYPE_SEMI)


def _shape(ea):
    operands = []
    for i in range(idaapi.UA_MAXOP):
        kind = idc.get_operand_type(ea, i)
        if not kind:
            break
        value = idc.get_operand_value(ea, i)
        literal = kind == idaapi.o_imm and not ida_segment.getseg(value)
        operands.append((kind, value if literal or kind == idaapi.o_reg else None))
    return idc.print_insn_mnem(ea), tuple(operands)


def _sites(ea):
    keys = {}
    for a, b in idautils.Chunks(ea):
        items = [p for p in idautils.Heads(a, b) if ida_bytes.is_code(ida_bytes.get_flags(p))]
        shapes = [_shape(p) for p in items]
        for i, p in enumerate(items):
            window = (tuple(shapes[max(0, i-2):i]), shapes[i], tuple(shapes[i+1:i+3]))
            keys[p] = hashlib.sha256(repr(window).encode()).hexdigest()[:24]
    return keys


def _data_head(ea):
    seg = ida_segment.getseg(ea)
    flags = ida_bytes.get_flags(ea)
    return (seg and seg.type in (ida_segment.SEG_DATA, ida_segment.SEG_BSS, ida_segment.SEG_CODE)
            and ida_bytes.is_data(flags) and ida_bytes.get_item_head(ea) == ea and not ida_funcs.get_func(ea))


def _globals(sites, selection, side):
    anchors = defaultdict(list)
    for site, key in sites.items():
        refs = set(idautils.DataRefsFrom(site))
        if len(refs) == 1:
            ea = refs.pop()
            if _data_head(ea):
                anchors[ea].append(key)
    if isinstance(selection, list):
        addrs = [parse_address(pair[side]) for pair in selection]
    else:
        addrs = sorted(anchors)
    rows = []
    for addr in addrs:
        if not _data_head(addr):
            raise ValueError(f"Expected a defined global data item at {addr:#x}")
        values = {}
        if ida_bytes.has_user_name(ida_bytes.get_flags(addr)):
            values["name"] = ida_name.get_name(addr)
        typ = _type_at(addr)
        if typ:
            values["type"] = _decl(typ)
        rows.append(dict(id=hex(addr), keys=sorted(set(anchors[addr])), values=values))
    return rows


def _locals(ea, sites, side):
    cf = decompile_checked(ea, fresh=True)
    cf.get_pseudocode()
    indices = {addr: index for index, addr in enumerate(sites)}
    sequence = hashlib.sha256("".join(sites.values()).encode()).hexdigest()
    rows = []
    for v in cf.get_lvars():
        ident = local_id(ea, v)
        values = {}
        protected_name = v.has_user_name or (side == "target" and v.has_nice_name)
        if (protected_name and v.name not in ("", "this", "result") and not _PLACEHOLDER.fullmatch(v.name)
                and (side == "target" or not has_subscript_in_name(v.name))):
            values["name"] = v.name
        if v.has_user_type:
            values["type"] = _decl(v.type())
        loc = ident.rsplit(":", 1)[-1]
        # Hex-Rays can locate a definition at an operand byte inside the
        # instruction (e.g. at head + 1 in an x86 register move).
        head = ida_bytes.get_item_head(v.defea) if v.defea != idaapi.BADADDR else None
        delta = v.defea - head if head is not None else None
        anchor = sites.get(head)
        keys = [f"{loc}/{v.width}/{delta}/{anchor}"] if anchor else []
        if head in indices:
            keys.append(f"{loc}/{v.width}/{delta}/{sequence}/{indices[head]}")
        if v.is_arg_var:
            index = list(cf.argidx).index(len(rows))
            keys = [f"argument/{index}/{loc}/{v.width}"]
        rows.append(dict(id=ident, keys=keys, values=values))
    return rows


def _inventory(ea, opts, side):
    out = {}
    if opts.get("prototype"):
        typ = _type_at(ea)
        out["prototype"] = _decl(typ) if typ else None
    sites = _sites(ea) if opts.get("globals") or opts.get("locals") else {}
    if opts.get("globals"):
        out["globals"] = _globals(sites, opts["globals"], side)
    if opts.get("locals"):
        rows = _locals(ea, sites, side)
        if isinstance(opts["locals"], list):
            wanted = {p[side] for p in opts["locals"]}
            rows = [r for r in rows if r["id"] in wanted]
            if {r["id"] for r in rows} != wanted:
                raise ValueError("Stale local_id; refresh list_locals for this function")
        out["locals"] = rows
    return out


def _bindings(source, target, selection):
    if isinstance(selection, list):
        return {p["source"]: p["target"] for p in selection}
    def unique_keys(rows):
        index = defaultdict(set)
        for row in rows:
            for key in row["keys"]:
                index[key].add(row["id"])
        return index
    left, right = unique_keys(source), unique_keys(target)
    candidates = defaultdict(set)
    owners = defaultdict(set)
    for key in left.keys() & right.keys():
        if len(left[key]) == len(right[key]) == 1:
            a, = left[key]
            b, = right[key]
            candidates[a].add(b)
            owners[b].add(a)
    return {a: b for a, options in candidates.items() if len(options) == 1
            for b in options if len(owners[b]) == 1}


def _set(ea, category, target, field, value, lib, apply):
    addr = ea if category != "globals" else parse_address(target)
    if field == "type":
        tif = ti.tinfo_t()
        ti.parse_decl(tif, None if apply else lib, value, ti.PT_SIL)
        if tif.empty() or (category == "prototype") != tif.is_func():
            raise ValueError("Invalid declaration for this object")
        if category == "globals" and tif.get_size() != ida_bytes.get_item_size(addr):
            raise ValueError("Target global extent differs from requested type")
    if not apply:
        return "pending"
    if category == "locals":
        if field == "name":
            _rename_local(ea, target, value)
        else:
            _set_local_type(ea, {"local_id": target, "ty": str(tif)})
    elif field == "name":
        if not ida_name.set_name(addr, value, ida_name.SN_CHECK | ida_name.SN_NOWARN):
            raise ValueError("Name rejected")
    else:
        applied = (_apply_global_tinfo(addr, tif)[0] if category == "globals"
                   else ti.apply_tinfo(addr, tif, ti.TINFO_DEFINITE))
        if not applied:
            raise ValueError("Type rejected")
        observed = _type_at(addr)
        if not observed or not observed.equals_to(tif):
            raise ValueError("Could not verify applied type")
    return "applied"


def transfer_metadata(ea, opts, source, apply):
    with ExitStack() as stack:
        return _transfer_metadata(ea, opts, source, apply, stack)


def _transfer_metadata(ea, opts, source, apply, stack):
    if source is None:
        data = _inventory(ea, opts, "source")
        declarations = [data["prototype"]] if data.get("prototype") else []
        for category in ("globals", "locals"):
            declarations.extend(r["values"]["type"] for r in data.get(category, []) if "type" in r["values"])
        data["types"] = _type_bundle(opts.get("types", []), declarations, stack)
        return {"metadata": data}
    current_data = _inventory(ea, opts, "target")
    statuses, lib = _merge_types(source["types"], apply, stack)
    out = {"types": statuses}
    if statuses and not apply:
        out["declarations"] = source["types"]["header"]
    if any(v in ("conflict", "failed") for v in statuses.values()):
        out["blocked"] = "Resolve conflicting or failed type definitions first"
        return {"metadata": out}
    def merge(category, target, field, value, existing):
        if existing is not None:
            return "unchanged" if existing == value else "conflict"
        try:
            return _set(ea, category, target, field, value, lib, apply)
        except (ValueError, RuntimeError) as exc:
            return {"error": str(exc)}
    if source.get("prototype"):
        current = _type_at(ea)
        out["prototype_declarations"] = {"source": source["prototype"], "target": _decl(current) if current else None}
        out["prototype"] = merge("prototype", None, "type", source["prototype"], _decl(current) if current else None)
    if apply and out.get("prototype") == "applied" and opts.get("locals"):
        current_data = _inventory(ea, opts, "target")
    for category in ("globals", "locals"):
        if category not in source:
            continue
        target_rows = {r["id"]: r for r in current_data[category]}
        bindings = _bindings(source[category], current_data[category], opts[category])
        edits = []
        for row in source[category]:
            if not row["values"]:
                continue
            target = bindings.get(row["id"])
            edit = {"source": row["id"], "target": target}
            if target not in target_rows:
                edit["status"] = "unresolved"
            else:
                before = target_rows[target]["values"]
                edit["values"] = row["values"]
                edit["existing"] = before
                edit["fields"] = {f: merge(category, target, f, val, before.get(f))
                                  for f, val in row["values"].items()}
            edits.append(edit)
        out[category] = edits
    return {"metadata": out}
