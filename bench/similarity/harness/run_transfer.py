"""Evaluate cross-build transfer plans against independently generated MSVC linker maps."""
import argparse
import collections
import json
import re
import time
from pathlib import Path

from ida_multi_mcp.server import IdaMultiMcpServer


def symbols(path):
    records = collections.defaultdict(set)
    pattern = re.compile(r"^\s*[0-9A-Fa-f]+:[0-9A-Fa-f]+\s+(\S+)\s+([0-9A-Fa-f]+)\s+f\s+")
    for line in Path(path).read_text(errors="replace").splitlines():
        match = pattern.match(line)
        if match:
            name, ea = match.groups()
            records[name].add(hex(int(ea, 16)))
    return {name: next(iter(eas)) for name, eas in records.items() if len(eas) == 1}


def evaluate(left, right, matches):
    labels = collections.defaultdict(set)
    for name in left.keys() & right.keys():
        labels[left[name]].add(right[name])
    counts = collections.Counter()
    by_kind = collections.defaultdict(collections.Counter)
    for row in matches:
        targets = labels.get(row["source"], set())
        if len(targets) != 1:
            continue
        expected, = targets
        counts["labelled"] += 1
        counts["labelled_shifted"] += expected != row["source"]
        kind = by_kind[row["kind"]]
        kind["total"] += 1
        if row["target"]:
            kind["correct"] += row["target"] == expected
            kind["wrong"] += row["target"] != expected
            kind["correct_shifted"] += row["target"] == expected != row["source"]
    return dict(counts=counts, by_kind=by_kind)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source")
    parser.add_argument("target")
    parser.add_argument("--maps", nargs=2)
    parser.add_argument("--review", action="store_true", help="Evaluate read-only top-five lists for unresolved functions")
    args = parser.parse_args()
    call = IdaMultiMcpServer().server.registry.methods["tools/call"]
    def invoke(**params):
        reply = call("transfer_functions", params)
        value = reply["structuredContent"]
        if reply.get("isError"):
            raise RuntimeError(value)
        return value
    start = time.monotonic()
    page = invoke(action="match", source_instance=args.source, target_instance=args.target, limit=200)
    elapsed = time.monotonic() - start
    matches = page.pop("matches")
    summary = dict(page, seconds=round(elapsed, 2))
    while page["next_offset"] is not None:
        page = invoke(action="page", plan_id=page["plan_id"], offset=page["next_offset"], limit=200)
        matches.extend(page["matches"])
    summary["shifted_by_kind"] = dict(collections.Counter(
        r["kind"] for r in matches if r["target"] and r["target"] != r["source"]))
    if args.maps:
        summary["validation"] = evaluate(*(symbols(path) for path in args.maps), matches)
    if args.review:
        truth = collections.defaultdict(set)
        if args.maps:
            left, right = (symbols(path) for path in args.maps)
            for name in left.keys() & right.keys():
                truth[left[name]].add(right[name])
        counts = collections.Counter()
        for row in matches:
            if row["target"] is not None:
                continue
            candidates = invoke(action="review", source_addr=row["source"], plan_id=page["plan_id"])["candidates"]
            counts["queries"] += 1
            counts["with_candidates"] += bool(candidates)
            counts["with_byte_windows"] += any(c["windows"] for c in candidates)
            targets = [c["target_addr"] for c in candidates]
            expected = truth[row["source"]]
            if len(expected) == 1:
                correct, = expected
                counts["labelled"] += 1
                counts["labelled_with_candidates"] += bool(candidates)
                counts["correct_first"] += correct in targets[:1]
                counts["correct_top_five"] += correct in targets
                if correct in targets and counts["inspected_pairs"] < 100:
                    pair = dict(source_addr=row["source"], target_addr=correct, plan_id=page["plan_id"])
                    evidence = invoke(action="review", **pair)["alignment"]
                    counts["inspected_pairs"] += 1
                    counts["pairs_with_alignment"] += bool(evidence["spans"])
                    blocked = call("transfer_functions", dict(action="apply", **pair))
                    assert blocked["isError"] and "not a resolved candidate" in blocked["structuredContent"]["error"]
                    for window in candidates[targets.index(correct)]["windows"][:1]:
                        from ida_multi_mcp.tools.similarity import _call_ida
                        for iid, field in ((args.source, "source_ea"), (args.target, "target_ea")):
                            data, = _call_ida(iid, "get_bytes", {"regions": {"addr": window[field], "size": 8}})
                            assert bytes(int(x, 16) for x in data["data"].split()).hex() == window["bytes"]
                        counts["windows_verified_in_both_idbs"] += 1
        summary["manual_review"] = counts
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
