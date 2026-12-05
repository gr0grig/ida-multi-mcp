import pytest

from ida_multi_mcp.tools.build_match import fingerprint, match_functions


@pytest.mark.parametrize(("reply", "message"), [
    ({"isError": True, "content": [{"type": "text", "text": "Method 'transfer_features' not found"}]},
     "Method 'transfer_features' not found. Update the plugin"),
    ({"error": "Identity changed", "hint": "Reopen the database"}, "Identity changed Reopen the database"),
])
def test_match_reports_worker_errors(monkeypatch, reply, message):
    from ida_multi_mcp.tools import similarity
    from unittest.mock import Mock

    responses = [
        {"structuredContent": {"finished": True}},
        {"structuredContent": {"sha256": "a" * 64, "function_count": 1}},
        reply,
    ]
    monkeypatch.setattr(similarity, "_router", Mock(route_request=Mock(side_effect=responses)))
    result = similarity.dispatch("transfer_functions", {"source_instance": "src", "target_instance": "dst"})
    assert "src: transfer_features:" in result["error"]
    assert message in result["error"]


def row(addr, *chunks):
    digest, sketch = fingerprint(chunks)
    return dict(addr=addr, digest=digest, sketch=sketch, size=sum(map(len, chunks)), landmarks=[])


def test_shifted_and_edited():
    sample = bytes(range(150))
    source = [row(100, sample), row(120, sample[::-1])]
    target = [row(550, sample[::-1]), row(450, sample[:40] + b"edited" + sample[40:])]
    similar, exact = match_functions(source, target)
    assert (similar["target"], similar["kind"]) == (450, "similar")
    assert (exact["target"], exact["kind"]) == (550, "identical_bytes")


@pytest.mark.parametrize("duplicate_side", ["source", "target"])
def test_clones_are_ambiguous(duplicate_side):
    source, target = [row(1, b"clone")], [row(2, b"clone")]
    (source if duplicate_side == "source" else target).append(row(3, b"clone"))
    assert all(r["target"] is None for r in match_functions(source, target))


def test_chunk_framing():
    assert fingerprint([b"abc", b"def"]) != fingerprint([b"abcdef"])


def test_plan_pages_and_selected_pair():
    from ida_multi_mcp.tools.build_match import transfer

    ends = {"a": [row("0x10", b"identical")], "b": [row("0x20", b"identical")]}
    writes = []
    def call(iid, tool, args):
        if tool == "analysis_status":
            return {"finished": True}
        if tool == "binary_fingerprint":
            return {"sha256": iid * 64, "arch": "x86", "function_count": 1}
        if tool == "transfer_features":
            return {"rows": ends[iid], "total": 1}
        assert args["input_hash"] == iid * 64
        assert args["digest"] == ends[iid][0]["digest"]
        if "values" in args:
            writes.append((iid, args["values"]))
            return {"fields": {"comment": "applied"}}
        return {"values": {"comment": "source note"} if iid == "a" else {}}

    plan = transfer({"source_instance": "a", "target_instance": "b"}, call)
    args = dict(plan_id=plan["plan_id"], source_addr="0x10", target_addr="0x20")
    assert transfer(dict(args, action="page"), call)["matches"] == plan["matches"]
    assert transfer(dict(args, action="preview"), call)["target_values"] == {}
    with pytest.raises(ValueError, match="resolved candidate"):
        transfer(dict(args, action="apply", target_addr="0x21"), call)
    assert not writes
    assert transfer(dict(args, action="apply"), call)["fields"]["comment"] == "applied"
    assert writes == [("b", {"comment": "source note"})]
    batch = transfer(dict(action="preview", plan_id=plan["plan_id"], pairs=[
        {"source_addr": "0x10", "target_addr": "0x21"},
        {"source_addr": "0x10", "target_addr": "0x20"},
    ]), call)["results"]
    assert "error" in batch[0] and batch[1]["source_values"] == {"comment": "source note"}


def test_import_slot_reused_for_different_ordinal():
    left = dict(row(1, b"jump A"), import_key=("BINK", "#36"))
    wrong = dict(row(2, b"jump A"), import_key=("BINK", "#43"))
    right = dict(row(3, b"jump B"), import_key=("BINK", "#36"))
    result, = match_functions([left], [wrong, right])
    assert (result["target"], result["kind"]) == (3, "import_thunk")
    result, = match_functions([left], [wrong])
    assert result["target"] is None


@pytest.mark.parametrize("opts", [
    {"locals": [{"source": "a", "target": "z"}, {"source": "b", "target": "z"}]},
    {"globals": [{"source": "0x10", "target": "0x20"}, {"source": "16", "target": "0x30"}]},
    {"locals": [{"name": "v1"}]}, {"prototype": 1}, {"types": "Header"},
])
def test_bad_metadata_options(opts):
    from ida_multi_mcp.tools.build_match import _metadata_options
    with pytest.raises(ValueError):
        _metadata_options(opts)
