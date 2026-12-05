"""Fast, address-independent fingerprints for matching related builds."""

import hashlib
import heapq
from .partial_review import ReviewIndex, align_ranges
import zlib
from collections import Counter, defaultdict
from threading import Lock
from uuid import uuid4


def fingerprint(chunks):
    """Hash chunk framing as well as bytes. Never form shingles across chunk gaps."""
    digest = hashlib.sha256()
    grams = set()
    for chunk in chunks:
        digest.update(len(chunk).to_bytes(8, "little"))
        digest.update(chunk)
        view = memoryview(chunk)
        grams.update(zlib.crc32(view[i:i + 8]) for i in range(len(chunk) - 7))
    return digest.hexdigest(), heapq.nsmallest(48, grams)


def _rank_candidates(source, target):
    """Return unique byte matches or ranked sketch overlap. Names and VAs are held out."""
    hashes = defaultdict(list)
    postings = defaultdict(list)
    for row in target:
        hashes[row["digest"]].append(row)
        for gram in row["sketch"]:
            postings[gram].append(row)
    source_counts = Counter(row["digest"] for row in source)
    matches = []
    for row in source:
        exact = hashes.get(row["digest"], [])
        base = {"source": row["addr"]}
        if exact:
            unique = len(exact) == source_counts[row["digest"]] == 1
            matches.append(dict(base, kind="identical_bytes" if unique else "ambiguous",
                                target=exact[0]["addr"] if unique else None,
                                candidates=len(exact)))
            continue
        votes = Counter()
        for gram in row["sketch"]:
            bucket = postings.get(gram, ())
            if len(bucket) <= 64:
                votes.update(other["addr"] for other in bucket)
        shortlist = votes.most_common(2)
        if shortlist and shortlist[0][1] >= 4:
            address, shared = shortlist[0]
            runner = shortlist[1][1] if len(shortlist) > 1 else 0
            kind = "similar" if shared >= 2 * runner + 1 else "ambiguous"
            matches.append(dict(base, kind=kind, target=address if kind == "similar" else None,
                                shared=shared, runner_up=runner))
        else:
            matches.append(dict(base, kind="unmatched", target=None))
    return matches

def match_functions(source, target):
    """Keep fuzzy pairs only if each function independently selects the other."""
    # IAT slots can be reassigned to a different DLL ordinal in the next build
    # while the jump instruction remains byte-for-byte identical.
    source_imports = Counter(row.get("import_key") for row in source if row.get("import_key"))
    target_imports = defaultdict(list)
    for row in target:
        if row.get("import_key"):
            target_imports[row["import_key"]].append(row)
    ordinary_source = [row for row in source if not row.get("import_key")]
    ordinary_target = [row for row in target if not row.get("import_key")]
    matches = _rank_candidates(ordinary_source, ordinary_target)
    if any(row["kind"] == "similar" for row in matches):
        reverse = {row["source"]: row for row in _rank_candidates(ordinary_target, ordinary_source)}
        source_sizes = {r["addr"]: r.get("size", 0) for r in ordinary_source}
        target_sizes = {r["addr"]: r.get("size", 0) for r in ordinary_target}
        for row in matches:
            if row["kind"] != "similar":
                continue
            a, b = source_sizes[row["source"]], target_sizes[row["target"]]
            if min(a, b) and max(a, b) > 2 * min(a, b):
                row.update(kind="partial", target=None, source_size=a, candidate_size=b)
            elif reverse[row["target"]]["target"] != row["source"]:
                row.update(kind="ambiguous", target=None)
    by_addr = {row["source"]: row for row in matches}
    for row in source:
        imp = row.get("import_key")
        if not imp:
            continue
        candidates = target_imports[imp]
        unique = len(candidates) == source_imports[imp] == 1
        by_addr[row["addr"]] = dict(source=row["addr"], kind="import_thunk" if unique else
                                    ("ambiguous" if candidates else "unmatched"),
                                    target=candidates[0]["addr"] if unique else None)
    return [by_addr[row["addr"]] for row in source]

# Plans contain only per-function match results and input guards. Eviction requires
# a fresh preview, so a client cannot inadvertently apply a different comparison.
_plans = {}
_lock = Lock()


def _snapshot(call, iid):
    status = call(iid, "analysis_status", {})
    if not isinstance(status, dict) or not status.get("finished"):
        raise ValueError(f"Wait for analysis to finish in {iid} before matching")
    identity = call(iid, "binary_fingerprint", {})
    if not identity or not identity.get("sha256"):
        raise ValueError(f"Missing input SHA-256 for {iid}")
    total = identity["function_count"]
    rows = []
    skipped = 0
    for offset in range(0, total, 24):
        page = call(iid, "transfer_features", {"offset": offset, "count": 24})
        if not page or page.get("total") != total or len(page.get("rows", [])) != min(24, total - offset):
            raise ValueError(f"Invalid fingerprint page from {iid} at {offset}")
        for row in page["rows"]:
            if row.get("error"):
                skipped += 1
            else:
                if "landmarks" not in row or not isinstance(row.get("size"), int):
                    raise ValueError(f"Update the IDA plugin in {iid} to provide positioned fingerprints")
                rows.append(row)
    if any("thunk_target" in row for row in rows):
        imports = {}
        offset = 0
        while offset is not None:
            page = call(iid, "imports", {"offset": offset, "count": 100})
            if not isinstance(page, dict) or "data" not in page:
                raise ValueError(f"Could not read imports from {iid}")
            for item in page["data"]:
                imports[item["addr"]] = (item["module"], item["imported_name"])
            offset = page.get("next_offset")
        for row in rows:
            row["import_key"] = imports.get(row.get("thunk_target"))
    after = call(iid, "binary_fingerprint", {})
    if after != identity or len({row["addr"] for row in rows}) != len(rows):
        raise ValueError(f"The database changed during fingerprinting in {iid}; retry")
    return identity, rows, skipped


def transfer(args, call):
    action = args.get("action", "match")
    if action == "match":
        src, dst = args["source_instance"], args["target_instance"]
        if src == dst:
            raise ValueError("Select two distinct databases")
        si, left, ls = _snapshot(call, src)
        ti, right, rs = _snapshot(call, dst)
        if si["arch"] != ti["arch"]:
            raise ValueError("Byte fingerprints require matching architectures")
        matches = match_functions(left, right)
        plan = dict(source=src, target=dst, source_hash=si["sha256"], target_hash=ti["sha256"],
                    review=ReviewIndex(left, right, matches), matches=matches, lookup={r["source"]: r for r in matches},
                    left={r["addr"]: r["digest"] for r in left},
                    right={r["addr"]: r["digest"] for r in right},
                    skipped={"source": ls, "target": rs}, counts=dict(Counter(r["kind"] for r in matches)))
        key = uuid4().hex
        with _lock:
            if len(_plans) >= 8:
                del _plans[next(iter(_plans))]
            _plans[key] = plan
    else:
        key = args["plan_id"]
        with _lock:
            plan = _plans.get(key)
        if plan is None:
            raise ValueError("Unknown or expired plan; run match again")
    if action == "review":
        addr = args.get("source_addr")
        if addr not in plan["lookup"]:
            raise ValueError("Select a source_addr from the match plan")
        if "target_addr" in args:
            dst = args["target_addr"]
            if dst not in plan["right"]:
                raise ValueError("Target is not a function start in this plan")
            def instructions(side, addr, digests):
                page = call(plan[side], "transfer_instruction_window", {
                    "addr": addr, "digest": digests[addr], "input_hash": plan[side + "_hash"]})
                if not isinstance(page, dict) or "chunks" not in page:
                    raise ValueError(f"Cannot read verified instructions from {side}; check plugin version and plan freshness")
                return page
            alignment = align_ranges(instructions("source", addr, plan["left"]),
                                     instructions("target", dst, plan["right"]))
            return {"source_addr": addr, "target_addr": dst, "alignment": alignment,
                    "source_instance": plan["source"], "target_instance": plan["target"]}
        limit = args.get("limit", 5)
        if not 1 <= limit <= 20:
            raise ValueError("Expected review limit in 1..20")
        return {"source_instance": plan["source"], "target_instance": plan["target"],
                "source_addr": addr, "match": plan["lookup"][addr],
                "candidates": plan["review"].candidates(addr, limit)}
    if action in ("match", "page"):
        offset, limit = args.get("offset", 0), args.get("limit", 25)
        if offset < 0 or not 1 <= limit <= 200:
            raise ValueError("Expected offset >= 0 and limit in 1..200")
        rows = plan["matches"]
        if args.get("kind"):
            rows = [row for row in rows if row["kind"] == args["kind"]]
        return dict(plan_id=key, source_hash=plan["source_hash"], target_hash=plan["target_hash"],
                    counts=plan["counts"], skipped=plan["skipped"], matches=rows[offset:offset + limit],
                    next_offset=offset + limit if offset + limit < len(rows) else None)
    if action not in ("preview", "apply"):
        raise ValueError("Unknown action")
    pairs = args.get("pairs")
    if pairs is None:
        return _transfer_pair(plan, action, args, call)
    if not isinstance(pairs, list) or not 1 <= len(pairs) <= 50:
        raise ValueError("Expected 1..50 explicit pairs")
    if "source_addr" in args or "target_addr" in args:
        raise ValueError("Use either pairs or one source_addr/target_addr pair")
    result = []
    for pair in pairs:
        if not isinstance(pair, dict):
            result.append({"error": "Expected a pair object"})
            continue
        try:
            result.append({**pair, **_transfer_pair(plan, action, {**args, **pair}, call)})
        except (ValueError, KeyError) as exc:
            result.append({**pair, "error": str(exc)})
    return {"results": result}


def _transfer_pair(plan, action, args, call):
    source, target = args["source_addr"], args["target_addr"]
    match = plan["lookup"].get(source)
    if not match or match["target"] != target or target is None:
        raise ValueError("Pair is not a resolved candidate in this plan")
    def endpoint(side, addr, digest, **extra):
        result = call(plan[side], "transfer_annotations", dict(
            addr=addr, digest=digest, input_hash=plan[side + "_hash"], **extra))
        if isinstance(result, dict) and result.get("error"):
            raise ValueError(f"{side}: {result['error']}")
        if not isinstance(result, dict) or not {"values", "fields", "metadata"}.intersection(result):
            raise ValueError(f"Could not verify or access {side} annotations")
        return result
    metadata_result = {}
    if "metadata" in args:
        opts = _metadata_options(args["metadata"])
        exported = endpoint("source", source, plan["left"][source], metadata=opts)
        if "metadata" not in exported:
            raise ValueError("Update the source IDA plugin to transfer typed metadata")
        merged = endpoint("target", target, plan["right"][target], metadata=opts,
                          source_metadata=exported["metadata"], apply_metadata=action == "apply")
        if "metadata" not in merged:
            raise ValueError("Update the target IDA plugin to transfer typed metadata")
        metadata_result = {"metadata": merged["metadata"]}
    values = endpoint("source", source, plan["left"][source])["values"]
    if action == "apply":
        return {**endpoint("target", target, plan["right"][target], values=values), **metadata_result}
    existing = endpoint("target", target, plan["right"][target])["values"]
    return dict(match=match, source_values=values, target_values=existing, **metadata_result)


def _metadata_options(options):
    if not isinstance(options, dict) or options.keys() - {"prototype", "types", "globals", "locals"}:
        raise ValueError("Expected metadata options: prototype, types, globals, locals")
    opts = dict(options)
    if "prototype" in opts and not isinstance(opts["prototype"], bool):
        raise ValueError("prototype must be a boolean")
    names = opts.get("types", [])
    if not isinstance(names, list) or not all(isinstance(n, str) and n for n in names):
        raise ValueError("types must be a list of named IDA types")
    for category in ("globals", "locals"):
        pairs = opts.get(category, False)
        if isinstance(pairs, bool):
            continue
        if not isinstance(pairs, list):
            raise ValueError(f"{category} must be a boolean or list of explicit source/target bindings")
        normalized = []
        for pair in pairs:
            if not isinstance(pair, dict) or set(pair) != {"source", "target"} or not all(
                    isinstance(v, str) and v for v in pair.values()):
                raise ValueError("Expected a source and target per binding")
            normalized.append({k: hex(int(v, 0)) for k, v in pair.items()} if category == "globals" else pair)
        if any(len({p[k] for p in normalized}) != len(normalized) for k in ("source", "target")):
            raise ValueError("Bindings must be one-to-one")
        opts[category] = normalized
    return opts


_BINDINGS = {"oneOf": [{"type": "boolean"}, {"type": "array", "items": {
    "type": "object", "required": ["source", "target"],
    "properties": {"source": {"type": "string"}, "target": {"type": "string"}}}}]}
_METADATA = {"type": "object", "description": "Optional extended metadata. Set globals/locals to true for unique reference or storage matches, or supply reviewed source/target address or local_id pairs. Explicit type names and dependencies are included. Generated local names are skipped.",
             "properties": {"prototype": {"type": "boolean"}, "types": {"type": "array", "items": {"type": "string"}},
                            "globals": _BINDINGS, "locals": _BINDINGS}, "additionalProperties": False}

SCHEMA = {
    "name": "transfer_functions",
    "description": "Match functions across related builds at shifted addresses. Match returns a paged plan. Preview or apply an explicit pair to copy user function names and comments into empty destination fields. Import thunks use their imported module and symbol. Use metadata to merge prototypes, named types, global names/types and saved local names/types. Use action=review with plan_id and source_addr for read-only partial candidates, alternatives and paired byte windows. Add target_addr to review up to 1536 normalized instructions per side and return aligned address ranges. Verify operands before applying individual edits. Use pairs for up to 50 reviewed transfers.",
    "outputSchema": {"type": "object", "additionalProperties": True},
    "inputSchema": {"type": "object", "properties": {
        "action": {"enum": ["match", "page", "review", "preview", "apply"], "type": "string"},
        **{key: {"type": "string"} for key in ("source_instance", "target_instance", "plan_id", "source_addr", "target_addr")},
        "metadata": _METADATA,
        "kind": {"type": "string", "enum": ["identical_bytes", "import_thunk", "similar", "partial", "ambiguous", "unmatched"],
                 "description": "Optional result filter applied before pagination. Use the same filter on each page."},
        "pairs": {"type": "array", "minItems": 1, "maxItems": 50,
                  "description": "Explicit reviewed pairs for preview or apply. Each reports its own outcome.",
                  "items": {"type": "object", "required": ["source_addr", "target_addr"],
                            "properties": {"source_addr": {"type": "string"}, "target_addr": {"type": "string"}, "metadata": _METADATA}}},
        "offset": {"type": "integer", "minimum": 0},
        "limit": {"type": "integer", "minimum": 1, "maximum": 200},
    }},
}
