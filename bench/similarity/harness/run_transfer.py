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
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
