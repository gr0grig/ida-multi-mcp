"""Persist decompiler finding reviews in the open IDB and check their evidence."""
import hashlib
import json
from typing import Annotated

import ida_bytes
import ida_funcs
import ida_hexrays as hx
import ida_name
import ida_nalt
import ida_typeinf
import ida_netnode
import idautils
import idc

from .rpc import tool
from .sync import IDAError, idasync
from .utils import parse_address

_NODE = "$ ida_multi_mcp.finding_reviews.v1"


def _records():
    blob = ida_netnode.netnode(_NODE).getblob(0, "R")
    return json.loads(blob) if blob else {}


def _save(records):
    node = ida_netnode.netnode(_NODE, 0, True)
    if not node.setblob(json.dumps(records, ensure_ascii=False).encode("utf-8"), 0, "R"):
        raise IDAError("Could not save finding reviews in this database")


def _key(row):
    identity = [row.get(k) for k in ("function", "rule", "ea", "global_ea")]
    identity.append(row.get("subject") or row["evidence"])
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:32]


def _range_digest(start, end):
    digest = hashlib.sha256()
    for pos in range(start, end, 65536):
        block = ida_bytes.get_bytes_and_mask(pos, min(65536, end - pos))
        if block:
            data, mask = block
            digest.update(data)
            digest.update(mask)
        else:
            digest.update(b"unloaded")
    return [start, end, digest.hexdigest()]


def _entity(ea, detailed, cache):
    func = ida_funcs.get_func(ea)
    start = func.start_ea if func else ida_bytes.get_item_head(ea)
    key = (start, detailed)
    if key in cache:
        return cache[key]
    name = ida_name.get_ea_name(start)
    ranges = idautils.Chunks(start) if func else [(start, start + ida_bytes.get_item_size(start))]
    state = [name, idc.get_type(start), [_range_digest(a, b) for a, b in ranges]]
    if detailed and not func:
        from .api_analysis import _referenced_layout

        tif = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(tif, start):
            state.append(_referenced_layout(tif, {}))
    if detailed and func:
        from .api_analysis import _snapshot_function

        try:
            cf = hx.decompile(start, None, hx.DECOMP_NO_CACHE)
        except hx.DecompilationFailure:
            cf = None
        if cf:
            cf.get_pseudocode()
            state.append({k: hashlib.sha256(v).hexdigest() for k, v in _snapshot_function(cf, {}).items()})
        else:
            state.append("decompilation unavailable")
    digest = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
    cache[key] = digest
    return digest


def _fingerprint(row, related, cache):
    addresses = {int(row[k], 16) for k in ("function", "ea", "global_ea") if row.get(k)}
    addresses.update(related)
    evidence = [row["evidence"], row["status"]]
    if row["rule"] == "unowned_code":
        evidence.append(_range_digest(int(row["ea"], 16), int(row["end_ea"], 16)))
    for ea in sorted(addresses):
        refs = sorted((x.frm, x.type, _entity(x.frm, False, cache)) for x in idautils.XrefsTo(ea, 0))
        evidence.append((ea, _entity(ea, True, cache), refs))
    return hashlib.sha256(json.dumps(evidence).encode()).hexdigest()


class ReviewFilter:
    def __init__(self, include_reviewed):
        self.records = _records()
        self.include_reviewed = include_reviewed
        self.cache = {}
        self.omitted = 0

    def visible(self, row):
        if not self.records:
            return True
        key = _key(row)
        record = self.records.get(key)
        if record is None:
            return True
        current = _fingerprint(row, record["related"], self.cache)
        accepted = current == record["fingerprint"]
        if accepted and not self.include_reviewed:
            self.omitted += 1
            return False
        row.update(review_id=key, review_state="reviewed" if accepted else "reopened",
                   review_note=record["note"], related_addrs=[hex(a) for a in record["related"]])
        return True


@tool
@idasync
def review_finding(
    action: Annotated[str, "record, list or forget"],
    rule: Annotated[str, "Exact rule from decomp_scan"] = "",
    addr: Annotated[str, "Evidence address (ea) of the finding"] = "",
    function: Annotated[str, "Containing function from decomp_scan; omit for standalone database findings"] = "",
    note: Annotated[str, "Reason for the review decision"] = "",
    related_addrs: Annotated[list[str] | None, "Additional evidence addresses in this IDB"] = None,
    subject: Annotated[str, "Optional exact subject to distinguish findings at the same address"] = "",
    evidence: Annotated[str, "Optional exact finding text to guard against a stale decision"] = "",
    review_id: Annotated[str, "Saved review ID for forget"] = "",
    offset: Annotated[int, "First saved review for list"] = 0,
    count: Annotated[int, "Maximum saved reviews to list (1..100)"] = 25,
) -> dict:
    """Record a reason for accepting one current finding. Ordinary scans omit it while the evidence matches. An edit to the examined function, its incoming references or related code can reopen the finding. List returns stored notes; use decomp_scan(include_reviewed=true) to verify their current state. Forget removes one decision. Save the IDB to persist records across sessions."""
    from .api_decomp_scan import Inspection, RULES, _code_spans, _global_row, _unnamed_global

    records = _records()
    if action == "list":
        if offset < 0 or not 1 <= count <= 100:
            raise IDAError("Expected offset >= 0 and count in 1..100")
        keys = sorted(records)
        rows = [dict(review_id=k, finding=records[k]["finding"], note=records[k]["note"],
                     related_addrs=[hex(a) for a in records[k]["related"]]) for k in keys[offset:offset+count]]
        return {"reviews": rows, "total": len(keys), "next_offset": offset+count if offset+count < len(keys) else None}
    if action == "forget":
        if review_id not in records:
            raise IDAError("Unknown review ID")
        del records[review_id]
        _save(records)
        return {"forgotten": review_id}
    if action != "record" or (rule not in RULES and rule != "unowned_code") or not addr or not note.strip():
        raise IDAError("Record requires an exact rule, evidence address and review note")
    ea = parse_address(addr)
    if rule == "unowned_code" and not function:
        span = next(_code_spans(ea), None)
        rows = [span[1]] if span and span[0] == ea and span[1] else []
    elif rule == "global_name" and not function:
        obj = _unnamed_global(ea)
        rows = [_global_row(*obj)] if obj else []
    else:
        func = ida_funcs.get_func(parse_address(function) if function else ea)
        if not func:
            raise IDAError("No containing function")
        scan = Inspection(func, {rule}, {rule})
        scan.inspect()
        rows = scan.rows.values()
    matches = [r for r in rows if r["ea"] == hex(ea) and (not subject or r.get("subject") == subject)
               and (not evidence or r["evidence"] == evidence)]
    if len(matches) != 1:
        raise IDAError(f"Matched {len(matches)} current findings; check the address, function, subject and evidence")
    row = matches[0]
    related = sorted({parse_address(a) for a in related_addrs or ()})
    if any(not ida_bytes.is_mapped(a) for a in related):
        raise IDAError("A related address is outside the database")
    key = _key(row)
    records[key] = {"finding": row, "note": note.strip(), "related": related,
                    "fingerprint": _fingerprint(row, related, {})}
    _save(records)
    return {"review_id": key, "finding": row, "note": note.strip(), "related_addrs": [hex(a) for a in related]}
