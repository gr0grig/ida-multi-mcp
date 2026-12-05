"""Fast, address-independent fingerprints for matching related builds."""

import hashlib
import heapq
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
    matches = _rank_candidates(source, target)
    if any(row["kind"] == "similar" for row in matches):
        reverse = {row["source"]: row for row in _rank_candidates(target, source)}
        for row in matches:
            if row["kind"] == "similar" and reverse[row["target"]]["target"] != row["source"]:
                row.update(kind="ambiguous", target=None)
    return matches

# Plans contain only per-function match results and input guards. Eviction requires
# a fresh preview, so a client cannot inadvertently apply a different comparison.
_plans = {}
_lock = Lock()


def _snapshot(call, iid):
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
                rows.append(row)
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
                    matches=matches, lookup={r["source"]: r for r in matches},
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
    if action in ("match", "page"):
        offset, limit = args.get("offset", 0), args.get("limit", 25)
        if offset < 0 or not 1 <= limit <= 200:
            raise ValueError("Expected offset >= 0 and limit in 1..200")
        rows = plan["matches"]
        return dict(plan_id=key, source_hash=plan["source_hash"], target_hash=plan["target_hash"],
                    counts=plan["counts"], skipped=plan["skipped"], matches=rows[offset:offset + limit],
                    next_offset=offset + limit if offset + limit < len(rows) else None)
    if action not in ("preview", "apply"):
        raise ValueError("Unknown action")
    source, target = args["source_addr"], args["target_addr"]
    match = plan["lookup"].get(source)
    if not match or match["target"] != target or target is None:
        raise ValueError("Pair is not a resolved candidate in this plan")
    def endpoint(side, addr, digest, **extra):
        result = call(plan[side], "transfer_annotations", dict(
            addr=addr, digest=digest, input_hash=plan[side + "_hash"], **extra))
        if not isinstance(result, dict) or ("values" not in result and "fields" not in result):
            raise ValueError(f"Could not verify or access {side} annotations")
        return result
    values = endpoint("source", source, plan["left"][source])["values"]
    if action == "apply":
        return endpoint("target", target, plan["right"][target], values=values)
    existing = endpoint("target", target, plan["right"][target])["values"]
    return dict(match=match, source_values=values, target_values=existing)


SCHEMA = {
    "name": "transfer_functions",
    "description": "Match functions in related builds without using addresses or names. Match returns a paged plan. Preview or apply an explicit pair to copy user function names and comments into empty destination fields. Review similar candidates before applying.",
    "inputSchema": {"type": "object", "properties": {
        "action": {"enum": ["match", "page", "preview", "apply"], "type": "string"},
        **{key: {"type": "string"} for key in ("source_instance", "target_instance", "plan_id", "source_addr", "target_addr")},
        "offset": {"type": "integer", "minimum": 0},
        "limit": {"type": "integer", "minimum": 1, "maximum": 200},
    }},
}
