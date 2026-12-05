import random

from ida_multi_mcp.tools.build_match import fingerprint, match_functions
from ida_multi_mcp.tools.partial_review import ReviewIndex, align_ranges, landmarks


def record(ea, chunks):
    raw = [data for _, data in chunks]
    digest, sketch = fingerprint(raw)
    return dict(addr=hex(ea), digest=digest, sketch=sketch, landmarks=landmarks(chunks))


def test_inlined_fragment_with_shifted_secondary_chunk():
    rng = random.Random(12)
    fragment = rng.randbytes(320)
    left = record(0x1000, [(0x1000, rng.randbytes(80)), (0x9000, fragment)])
    target = record(0x5000, [(0x5000, rng.randbytes(513) + fragment + rng.randbytes(220))])
    distractor = record(0x7000, [(0x7000, rng.randbytes(1800))])
    rows = match_functions([left], [target, distractor])
    index = ReviewIndex([left], [target, distractor], rows)
    hit, = index.candidates(left["addr"], 5)
    assert hit["target_addr"] == target["addr"]
    assert hit["windows_at_same_shift"] >= 3
    for win in hit["windows"]:
        a = int(win["source_ea"], 16) - 0x9000
        b = int(win["target_ea"], 16) - 0x5000 - 513
        assert a == b and fragment[a:a+8].hex() == win["bytes"]


def test_ranges_stop_at_chunk_boundaries_and_report_prefix_limit():
    def chunk(start, keys):
        return [(start+i*2, start+i*2+2, k) for i,k in enumerate(keys)]
    a = {"chunks": [chunk(256, "ABC"), chunk(4096, "DEF")], "truncated": False}
    b = {"chunks": [chunk(512, "ABCDEF")], "truncated": True}
    out = align_ranges(a, b)
    assert out["aligned_instructions"] == 6 and out["target_truncated"]
    assert [(s["source_start"],s["source_end"]) for s in out["spans"]] == [
        ("0x100", "0x106"), ("0x1000", "0x1006")]


def test_clone_alternatives_stay_distinct():
    targets = [record(addr, [(addr, b"tiny")]) for addr in [256, 512]]
    src = record(4096, [(4096, b"tiny")])
    matches = match_functions([src], targets)
    assert matches[0]["target"] is None
    review = ReviewIndex([src], targets, matches)
    assert {c["target_addr"] for c in review.candidates(src["addr"], 5)} == {"0x100","0x200"}
