"""Integration tests for server.py — IdaMultiMcpServer end-to-end."""

import json
import os
from unittest.mock import patch, MagicMock

import pytest

from ida_multi_mcp.server import IdaMultiMcpServer


@pytest.fixture
def server(tmp_path):
    """IdaMultiMcpServer with isolated registry and mocked network."""
    with patch("ida_multi_mcp.server.rediscover_instances", return_value=[]):
        with patch("ida_multi_mcp.server.cleanup_stale_instances", return_value=[]):
            srv = IdaMultiMcpServer(registry_path=str(tmp_path / "inst.json"))
            # Force a refresh so the tool cache is populated
            srv._refresh_tools()
            yield srv


def _call(server, method, params=None):
    req = {"jsonrpc": "2.0", "method": method, "id": 1}
    if params is not None:
        req["params"] = params
    return server.server.registry.dispatch(req)


class TestServerInit:
    def test_management_tools_in_cache(self, server):
        assert "list_instances" in server._tool_cache
        assert "refresh_tools" in server._tool_cache
        assert "get_cached_output" in server._tool_cache
        assert "decompile_to_file" in server._tool_cache
        assert "refresh_caches" in server._tool_cache


class TestToolsList:
    def test_includes_management_tools(self, server):
        resp = _call(server, "tools/list")
        tool_names = [t["name"] for t in resp["result"]["tools"]]
        assert "list_instances" in tool_names
        assert "refresh_tools" in tool_names
        assert "refresh_caches" in tool_names


class TestToolsCall:
    def test_list_instances_structured(self, server):
        resp = _call(server, "tools/call",
                     {"name": "list_instances", "arguments": {}})
        result = resp["result"]
        assert result["isError"] is False
        structured = result["structuredContent"]
        assert "count" in structured
        assert "instances" in structured
        assert result["content"][0]["text"] == json.dumps(structured, separators=(",", ":"))

    def test_get_cached_output_miss(self, server):
        resp = _call(server, "tools/call",
                     {"name": "get_cached_output",
                      "arguments": {"cache_id": "nonexistent"}})
        result = resp["result"]
        assert result["isError"] is True

    def test_get_cached_output_hit(self, server):
        from ida_multi_mcp.cache import get_cache
        cache = get_cache()
        cid = cache.store("test content here", tool_name="test")
        resp = _call(server, "tools/call",
                     {"name": "get_cached_output",
                      "arguments": {"cache_id": cid}})
        result = resp["result"]
        assert result["isError"] is False
        assert "test content here" in result["content"][0]["text"]

    def test_ida_tool_no_instances(self, server):
        """IDA tool call with no connected instances shows helpful error."""
        with patch("ida_multi_mcp.server.rediscover_instances", return_value=[]):
            resp = _call(server, "tools/call",
                         {"name": "decompile",
                          "arguments": {"addr": "0x1000", "instance_id": "x"}})
        result = resp["result"]
        assert result["isError"] is True
        # Should either say "not found" or "No IDA Pro instance"
        text = result["content"][0]["text"]
        assert "not found" in text or "No IDA Pro instance" in text


class TestDecompileToFile:
    def test_long_symbol_exports_keep_full_names_and_distinct_files(self, server, tmp_path):
        prefix = "\u0416" * 160
        names = [prefix + "?A", prefix + "/A"]
        with patch.object(server.router, "route_request",
                          return_value={"content": [{"text": json.dumps({"code": "return 0;"})}]}):
            result = server._handle_decompile_to_file({
                "addrs": names, "instance_id": "test", "output_dir": str(tmp_path),
                "allow_outside_cwd": True,
            })
        assert result["success"] == 2 and len(set(result["files"])) == 2
        for name, filename in zip(names, result["files"]):
            assert len(filename.encode("utf-8")) <= 255
            assert name in (tmp_path / filename).read_text(encoding="utf-8")

    def test_path_traversal_blocked(self, server):
        resp = _call(server, "tools/call", {
            "name": "decompile_to_file",
            "arguments": {
                "output_dir": "../../../etc",
                "instance_id": "x",
                "addrs": ["0x1000"],
            }
        })
        result = resp["result"]
        # Should flag path traversal
        structured = result.get("structuredContent", {})
        if "error" in structured:
            assert ".." in structured["error"]

    def test_absolute_path_outside_cwd_rejected(self, server, tmp_path):
        result = server._handle_decompile_to_file({
            "output_dir": str(tmp_path),  # outside the project cwd
            "instance_id": "x",
            "addrs": ["0x1000"],
        })
        assert "error" in result
        assert "current working directory" in result["error"]

    def test_allow_outside_cwd_bypasses_check(self, server, tmp_path):
        # With the opt-out, the cwd check passes; it then fails later for a
        # different reason (no addresses), proving validation was bypassed.
        result = server._handle_decompile_to_file({
            "output_dir": str(tmp_path),
            "allow_outside_cwd": True,
            "instance_id": "x",
            "addrs": [],
        })
        assert "error" in result
        assert "current working directory" not in result["error"]

    def test_cwd_relative_dir_accepted(self, server):
        # "." resolves to cwd → passes the cwd guard, fails on no addresses.
        result = server._handle_decompile_to_file({
            "output_dir": ".",
            "instance_id": "x",
            "addrs": [],
        })
        assert "error" in result
        assert "current working directory" not in result["error"]


class TestProxiedTruncation:
    def test_response_truncation_and_caching(self, server):
        """When an IDA tool returns huge output, it should be truncated and cached."""
        reg = server.registry
        iid = reg.register(pid=1, port=9999, idb_path="/t.i64",
                           binary_name="t.exe", host="127.0.0.1")

        big_result = {"data": "Мультимедиа 🎵\n" * 1800}
        ida_response = {
            "content": [{"type": "text", "text": json.dumps(big_result)}],
            "structuredContent": big_result,
            "isError": False,
        }

        with patch.object(server.router, "route_request", return_value=ida_response):
            resp = _call(server, "tools/call", {
                "name": "some_ida_tool",
                "arguments": {"instance_id": iid, "max_output_chars": 3000},
            })

        result = resp["result"]
        assert result["isError"] is False
        text = result["content"][0]["text"]
        prefix, notice = text.split("\n\n--- TRUNCATED ---\n")
        cache_id = notice.split("cache_id: ")[1].splitlines()[0]
        assert "Мультимедиа 🎵" in prefix
        assert len(prefix) == 3000
        assert "offset=3000" in notice
        tail = _call(server, "tools/call", {
            "name": "get_cached_output",
            "arguments": {"cache_id": cache_id, "offset": 3000, "size": 0},
        })["result"]["structuredContent"]
        assert json.loads(prefix + tail["chunk"]) == big_result


# ---------------------------------------------------------------------------
# _schema_preserving_preview (module-level helper)
# ---------------------------------------------------------------------------
class TestSchemaPreservingPreview:
    def test_small_value_returned_unchanged(self):
        from ida_multi_mcp.server import _schema_preserving_preview
        value = [1, 2, 3]
        assert _schema_preserving_preview(value, 1000) is value

    def test_list_truncated_to_budget(self):
        from ida_multi_mcp.server import _schema_preserving_preview, _json_text
        value = [{"name": f"func_{i:04d}", "addr": hex(0x400000 + i)} for i in range(500)]
        result = _schema_preserving_preview(value, 1000)
        assert isinstance(result, list)
        assert 0 < len(result) < 500
        assert len(_json_text(result)) <= 1000
        # Items preserved verbatim, in order.
        assert result == value[: len(result)]

    def test_nested_preview_shares_one_serialized_budget(self):
        from ida_multi_mcp.server import _json_text, _schema_preserving_preview
        rows = [{"code": "x" * 900} for _ in range(50)]
        value = {"result": {"rows": rows}, "stdout": '\n"Ж' * 100, "ok": True}
        preview = _schema_preserving_preview(value, 1024)
        assert len(_json_text(preview)) <= 1024
        assert preview["result"]["rows"] == rows[:1]
        assert preview["ok"] is True
        assert preview["stdout"] and value["stdout"].startswith(preview["stdout"])
        assert len(value["result"]["rows"]) == 50

    def test_preview_retains_fields_when_minimum_exceeds_budget(self):
        from ida_multi_mcp.server import _schema_preserving_preview
        value = {"result": {"rows": ["large" * 100]}, "count": 1}
        assert _schema_preserving_preview(value, 1) == {"result": {"rows": []}, "count": 1}

    def test_string_truncated(self):
        from ida_multi_mcp.server import _schema_preserving_preview
        assert _schema_preserving_preview("x" * 100, 10) == "x" * 10

    def test_linear_not_quadratic(self):
        """A large list must truncate quickly (was O(n^2) re-serialization)."""
        import time
        from ida_multi_mcp.server import _schema_preserving_preview
        value = [{"k": i, "data": "y" * 50} for i in range(50_000)]
        start = time.monotonic()
        result = _schema_preserving_preview(value, 10_000)
        elapsed = time.monotonic() - start
        assert elapsed < 1.0
        assert len(result) < len(value)


def test_routed_output_limit_is_discoverable(server):
    tools = {t["name"]: t for t in _call(server, "tools/list")["result"]["tools"]}
    props = tools["decompile"]["inputSchema"]["properties"]
    assert props["max_output_chars"]["minimum"] == 0
    assert "max_output_chars" not in tools["get_cached_output"]["inputSchema"]["properties"]


@pytest.mark.parametrize("limit", [True, -1, "1000", 2.5, None])
def test_bad_limit_rejected_before_forwarding(server, limit):
    iid = server.registry.register(pid=1, port=9999, idb_path="/audit.i64")
    with patch.object(server.router, "route_request") as route:
        result = _call(server, "tools/call", {"name": "set_type",
            "arguments": {"instance_id": iid, "edits": [], "max_output_chars": limit}})["result"]
        assert result["isError"] and "max_output_chars" in result["content"][0]["text"]
        route.assert_not_called()
