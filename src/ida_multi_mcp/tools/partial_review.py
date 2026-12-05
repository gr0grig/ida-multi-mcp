"""Read-only cross-build candidate retrieval and evidence for manual review."""
from bisect import bisect_left
from collections import Counter, defaultdict
from difflib import SequenceMatcher
from heapq import nsmallest
from math import log2
from zlib import crc32


def landmarks(chunks):
    """Sample literal eight-byte windows; positions are real IDB addresses."""
    selected = {}
    repeated = set()
    for start, data in chunks:
        view = memoryview(data)
        for block in range(0, len(data) - 7, 24):
            stop = min(block + 24, len(data) - 7)
            pos = min(range(block, stop), key=lambda i: crc32(view[i:i + 8]))
            literal = data[pos:pos + 8]
            if literal in selected:
                repeated.add(literal)
            else:
                selected[literal] = start + pos
    keys = nsmallest(128, selected.keys() - repeated, key=lambda k: (crc32(k), k))
    return [(k.hex(), selected[k]) for k in keys]


class ReviewIndex:
    def __init__(self, source, target, matches):
        self.source = {row["addr"]: row for row in source}
        self.target = {row["addr"]: row for row in target}
        self.exact = defaultdict(list)
        self.windows = defaultdict(list)
        self.sketch = defaultdict(list)
        for row in target:
            addr = row["addr"]
            self.exact[row["digest"]].append(addr)
            for literal, pos in row.get("landmarks", ()):
                self.windows[literal].append((addr, pos))
            for gram in row["sketch"]:
                self.sketch[gram].append(addr)

        # Only interpolate between two verified byte-identical neighbors when
        # both builds have the same number of intervening function starts.
        def numeric(addr):
            return int(addr, 16) if isinstance(addr, str) else addr
        left = sorted(self.source, key=numeric)
        right = sorted(self.target, key=numeric)
        lrank = {addr: i for i, addr in enumerate(left)}
        rrank = {addr: i for i, addr in enumerate(right)}
        anchors = sorted((lrank[r["source"]], rrank[r["target"]]) for r in matches
                         if r["kind"] == "identical_bytes" and len(self.source[r["source"]]["sketch"]) >= 8)
        self.neighbors = {}
        for (a, b), (c, d) in zip(anchors, anchors[1:]):
            if 1 < c - a <= 12 and c - a == d - b:
                for step in range(1, c - a):
                    self.neighbors[left[a + step]] = (right[b + step], left[a], right[b], left[c], right[d])

        self.resolved = {r["source"]: r["target"] for r in matches if r["target"] is not None}
        self.thunks = defaultdict(list)
        for row in target:
            if row.get("thunk_target"):
                self.thunks[row["thunk_target"]].append(row["addr"])

        # Use local runs, not a single image-wide relocation. Two nearby
        # anchors can straddle insertions, so keep several plausible starts.
        reliable = [r for r in matches if r["kind"] == "identical_bytes" or
                    (r["kind"] == "similar" and r["shared"] >= 8)]
        ordered = sorted((lrank[r["source"]], rrank[r["target"]]) for r in reliable)
        self.ranks = [a for a, _ in ordered]
        self.anchors = ordered
        self.left, self.right, self.left_rank = left, right, lrank
        self.left_eas = [numeric(a) for a in left]
        self.right_eas = [numeric(a) for a in right]

    def _layout_candidates(self, addr):
        i = self.left_rank[addr]
        at = bisect_left(self.ranks, i)
        evidence = defaultdict(list)
        for a, b in self.anchors[max(0, at-2):at+2]:
            distance = abs(i - a)
            if distance == 0 or distance > 12:
                continue
            predicted = b + i - a
            byte_delta = self.left_eas[i] - self.left_eas[a]
            for j in range(max(0, predicted-2), min(len(self.right), predicted+3)):
                offset_error = abs(self.right_eas[j] - self.right_eas[b] - byte_delta)
                rank_error = abs(j-predicted)
                strength = (18 / (1 + rank_error) + 32 / (1 + offset_error/8)) / (1 + distance/6)
                evidence[self.right[j]].append((strength, self.left[a], self.right[b]))
        return evidence

    def candidates(self, addr, limit):
        row = self.source[addr]
        scores = Counter()
        pairs = defaultdict(list)
        shared = Counter()
        total = len(self.target)
        rare_limit = max(2, total // 20)
        for literal, src in row.get("landmarks", ()):
            hits = self.windows.get(literal, ())
            if 0 < len(hits) <= min(32, rare_limit):
                weight = log2(1 + total / len(hits))
                for dst_func, dst in hits:
                    scores[dst_func] += weight
                    pairs[dst_func].append((src, dst, literal))
        for gram in row["sketch"]:
            hits = self.sketch.get(gram, ())
            if 0 < len(hits) <= min(64, rare_limit):
                weight = log2(1 + total / len(hits))
                for dst_func in hits:
                    scores[dst_func] += weight / 4
                    shared[dst_func] += 1
        exact = set(self.exact.get(row["digest"], ()))
        choices = exact | {k for k in scores if len(pairs[k]) >= 2 or shared[k] >= 2}
        bracket = self.neighbors.get(addr)
        neighbor = bracket[0] if bracket else None
        if neighbor is not None:
            choices.add(neighbor)
        layout = self._layout_candidates(addr)
        choices.update(k for k, votes in layout.items() if len(votes) >= 2)
        mapped_callee = self.resolved.get(row.get("thunk_target"))
        wrappers = self.thunks.get(mapped_callee, ())
        choices.update(wrappers)
        def rank(k):
            votes = layout.get(k, ())
            location_score = sum(v[0] for v in votes)
            a, b = row.get("size", 0), self.target[k].get("size", 0)
            agreement = min(a, b) / max(a, b, 1)
            score = scores[k] + location_score * agreement + (32 if k == neighbor else 0)
            if k in wrappers:
                score += 100
            return (-(score + (80 if k in exact else 0)), k)

        found = []
        for k in sorted(choices, key=rank):
            if row.get("import_key") != self.target[k].get("import_key"):
                continue
            anchors = sorted(pairs[k])
            shifts = Counter(dst - src for src, dst, _ in anchors)
            anchors.sort(key=lambda hit: -shifts[hit[1] - hit[0]])
            found.append({"target_addr": k, "identical_bytes": k in exact,
                          "order_supported": k == neighbor or k in layout, "shared_sketch": shared[k], "shared_windows": len(anchors),
                          "windows_at_same_shift": max(shifts.values(), default=0),
                          "windows": [{"source_ea": hex(s), "target_ea": hex(d), "bytes": literal}
                                      for s, d, literal in anchors[:6]]})
            if k in layout:
                found[-1]["layout_anchors"] = [[a, b] for _, a, b in layout[k]]
            if k in wrappers:
                found[-1]["thunk_targets"] = [row["thunk_target"], mapped_callee]
            if k == neighbor:
                found[-1]["flanking_pairs"] = [list(bracket[1:3]), list(bracket[3:5])]
            if len(found) == limit:
                break
        return found


def align_ranges(left, right):
    """Align normalized instructions, separating fragment tails from other chunks."""
    def flatten(chunks, separator):
        rows = []
        for chunk in chunks:
            if rows:
                rows.append((None, None, separator))
            rows.extend(chunk)
        return rows
    a = flatten(left["chunks"], "source boundary")
    b = flatten(right["chunks"], "target boundary")
    matcher = SequenceMatcher(None, [r[2] for r in a], [r[2] for r in b], autojunk=False)
    spans = []
    for i, j, count in matcher.get_matching_blocks():
        if count >= 3:
            spans.append({"source_start": hex(a[i][0]), "source_end": hex(a[i+count-1][1]),
                          "target_start": hex(b[j][0]), "target_end": hex(b[j+count-1][1]),
                          "instructions": count})
    spans.sort(key=lambda s: -s["instructions"])
    return {"spans": spans[:20], "span_count": len(spans),
            "aligned_instructions": sum(s["instructions"] for s in spans),
            "source_inspected": sum(map(len, left["chunks"])),
            "target_inspected": sum(map(len, right["chunks"])),
            "source_truncated": left["truncated"], "target_truncated": right["truncated"]}
