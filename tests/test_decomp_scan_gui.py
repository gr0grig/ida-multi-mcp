"""Opt-in live MCP recovery regression. Select IDA_HEADLESS=1 or IDA_GUI and set MSVC_X86_BIN.

Builds its own inputs and uses a private registry and fresh IDBs under tmp_path.
The SDK operations which seed bad metadata apply exclusively to these fixtures.
"""

import ast
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import time

import pytest
import jsonschema

from ida_multi_mcp.idalib_manager import IdalibManager
from ida_multi_mcp.registry import InstanceRegistry
from ida_multi_mcp.server import IdaMultiMcpServer

FIXTURES = Path(__file__).parent / "fixtures"
HEADLESS = os.environ.get("IDA_HEADLESS") == "1"
LIVE_IDA = HEADLESS or bool(os.environ.get("IDA_GUI"))
pytestmark = pytest.mark.skipif(
    not LIVE_IDA or not os.environ.get("MSVC_X86_BIN"),
    reason="requires IDA_HEADLESS=1 or IDA_GUI and the x86 MSVC tools",
)


# Each mapping is asserted against findings from a native fixture at the indicated repair stage.
RECOVERY_CASES = {
    "record": {
        "raw_record": "raw_fields argument_name",
        "dispatch": "virtual_slot",
        "init_object": "method_table object_type global_name",
        "flags": "untyped_constant local_name partial_value",
        "byte_slice": "packed_bits",
        "read_global": "global_name warning",
        "array_sum": "pointer_stride",
    },
    "abi": {
        "consume": "field_type",
        "fetch": "absolute_memory",
        "field_array": "pointer_stride",
        "single_field": "raw_fields",
        "forwarded": "argument_type",
        "returned": "return_cast",
        "read_word": "table_element",
        "plus_reg": "uninitialized_local",
        "pop_two": "call_signature",
        "narrow_result": "return_width",
        "do_x87": "noreturn",
    },
    "extra_registers": {"two_results": "additional_result"},
    "conflicting_types": {
        "forwarded": "type_conflict",
        "get_pair": "register_argument",
    },
    "array_bounds": {"bounds": "array_end", "sum": "array_end"},
    "boundaries": {"branch": "jumpout ida_problem"},
    "codegen": {
        "from_words": "bit_coercion",
        "inspect_bcd": "inline_assembly",
        "inspect_segment": "inline_assembly",
        "mixed_halves": "partial_value",
    },
    "renamed": {"typed_record": "function_name"},
    "callbacks": {"via_argument": "function_prototype callback_prototype"},
    "failure": {"long_body": "decompile_failed"},
    "eh4_data": {"get_scope_table": "seh_target_data"},
    "x87_environment": {"update_status": "missing_x87_env_store", "folded_control": "folded_x87_word"},
    "nan_call": {"classify_nan": "missing_nan_call"},
    "xadd": {"release_at_zero": "xadd_zero_test"},
    "x87_rounding": {"scale": "x87_rounding_cast"},
}


class Client:
    def __init__(self, instance):
        self.instance = instance
        self.server = IdaMultiMcpServer()
        self.exports = {}

    def call(self, name, /, **args):
        data = self.call_result(name, **args)
        if isinstance(data, dict):
            assert not data.get("error"), data
        return data

    def call_result(self, name, /, **args):
        reply = self.server.server.registry.dispatch(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": dict(args, instance_id=self.instance),
                },
            }
        )
        assert "error" not in reply, reply
        result = reply["result"]
        assert not result.get("isError"), result
        return result["structuredContent"]

    def python(self, code):
        result = self.call("py_eval", code=code)
        assert not result["stderr"], result
        return result["stdout"].strip()

    def scan(self, **args):
        result = self.call("decomp_scan", count=100, **args)
        assert not result["errors"], result["errors"]
        return result

    def declare(self, *decls):
        self.edit("declare_type", decls=list(decls))

    def edit(self, name, **args):
        rows = self.call(name, **args)
        if isinstance(rows, dict):
            rows = rows["result"]
        assert all(row.get("ok") for row in rows), rows

    def types(self, **signatures):
        self.edit(
            "set_type",
            edits=[
                {"kind": "function", "addr": self.exports[n], "signature": signature}
                for n, signature in signatures.items()
            ],
        )

    def code(self, name):
        return self.call("decompile", addr=self.exports[name])["code"]

    def verify_findings(self, expected, **kwargs):
        result = self.scan(include_remnants=True, limit=500, **kwargs)
        assert result["next_finding_offset"] is None and result["next_offset"] is None
        for func, rules in expected.items():
            found = {
                f["rule"]
                for f in result["findings"]
                if f["function"] == self.exports[func]
            }
            assert set(rules.split()) <= found, (func, found, result)
        return result


@contextmanager
def _gui_instance(input_file):
    process = subprocess.Popen(
        [os.environ["IDA_GUI"], "-A", "-L" + str(input_file) + ".log", str(input_file)],
        cwd=input_file.parent,
    )
    try:
        until = time.monotonic() + 90
        registry = InstanceRegistry()
        while time.monotonic() < until:
            assert process.poll() is None, "IDA exited during startup"
            instance = next(
                (
                    key
                    for key, info in registry.list_instances().items()
                    if info.get("pid") == process.pid
                ),
                None,
            )
            if instance:
                break
            time.sleep(0.25)
        else:
            pytest.fail(f"IDA did not register; see {input_file}.log")
        yield instance
    finally:
        if process.poll() is None:
            subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"(Get-Process -Id {process.pid}).CloseMainWindow() | Out-Null",
                ],
                timeout=10,
            )
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.terminate()  # only this disposable test child
            process.wait(timeout=10)


@contextmanager
def _headless_instance(input_file):
    manager = IdalibManager(InstanceRegistry())
    session = manager.spawn_session(str(input_file), unsafe=True)
    assert "instance_id" in session, session
    try:
        yield session["instance_id"]
    finally:
        assert manager.close_session(session["instance_id"]).get("ok")


@contextmanager
def live_session(input_file, *, load_exports=True):
    backend = _headless_instance if HEADLESS else _gui_instance
    with backend(input_file) as instance:
        client = Client(instance)
        assert client.call("analysis_wait", timeout_sec=60)["finished"]
        if load_exports:
            exports = ast.literal_eval(
                client.python("import idautils\nprint(list(idautils.Entries()))")
            )
            client.exports = {
                name.lstrip("_").split("@")[0]: hex(ea) for _, _, ea, name in exports
            }
        yield client


@pytest.fixture
def build(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))

    def compile_sample(
        name, architecture="x86", optimization="/O1", *, native_entry=None
    ):
        tools = Path(os.environ["MSVC_X86_BIN"])
        if architecture == "x64":
            tools = Path(os.environ.get("MSVC_X64_BIN", tools.parent / "x64"))
            if not (tools / "cl.exe").is_file():
                pytest.skip(
                    "requires x64-targeting MSVC alongside the x86 tools or MSVC_X64_BIN"
                )
        src = FIXTURES / (name if Path(name).suffix else name + ".c")
        subprocess.run(
            [
                tools / "cl.exe",
                "/nologo",
                "/c",
                "/GS-",
                optimization,
                "/Oy-",
                "/Fofixture.obj",
                src,
            ],
            cwd=tmp_path,
            check=True,
        )
        dst = tmp_path / (src.stem + ".dll")
        subprocess.run(
            [
                tools / "link.exe",
                "/nologo",
                "/dll",
                "/noentry",
                "/nodefaultlib",
                "/opt:noicf",
                "/out:" + str(dst),
                "fixture.obj",
            ],
            cwd=tmp_path,
            check=True,
        )
        if native_entry:
            check = tmp_path / (src.stem + ".exe")
            subprocess.run(
                [
                    tools / "link.exe",
                    "/nologo",
                    "/nodefaultlib",
                    "/subsystem:console",
                    "/entry:" + native_entry,
                    "/out:" + str(check),
                    "fixture.obj",
                ],
                cwd=tmp_path,
                check=True,
            )
            subprocess.run([check], cwd=tmp_path, check=True, timeout=10)
        return dst

    return compile_sample


def test_insn_query_scopes_operands_and_continuations(build):
    with live_session(build("insn_query_chunks")) as c:
        owner, other, tail = (int(c.exports[n], 16) for n in ("owner", "other_owner", "shared_tail"))
        addresses = ast.literal_eval(c.python(f"""
import ida_funcs as f, idc, idautils
start = {tail}
end = f.get_func(start).end_ea
assert f.del_func(start)
for entry in ({owner}, {other}):
    assert f.append_func_tail(f.get_func(entry), start, end), (hex(entry), hex(start), hex(end), list(idautils.Chunks(entry)))
print(sorted(idautils.FuncItems({owner})))
"""))

        def query(**pattern):
            page = c.call("insn_query", queries=pattern)[0]
            assert "error" not in page, page
            return page

        default = c.call("set_instruction_intrinsic", addr=hex(tail))
        assert default["function"] == default["default_owner"] == hex(owner)
        assert default["shared_owners"] == [hex(ea) for ea in sorted((owner, other))]
        assert "shared_owners" not in c.call("set_instruction_intrinsic", addr=hex(owner))
        for func in (owner, other):
            annotation = c.call("set_instruction_intrinsic", addr=hex(tail), function_addr=hex(func))
            assert annotation["function"] == hex(func) and annotation["current"] is None
            assert annotation["shared_owners"] == default["shared_owners"]
            assert annotation["default_owner"] == default["default_owner"]
            (row,) = query(func=func, mnem="mov", op1="0x8")["matches"]
            assert row["addr"] == hex(tail)
            assert row["fn"]["addr"] == hex(func)
            size = 29 if func == owner else 24
            assert int(row["fn"]["size"], 16) == size
            address = hex(func + 1)
            target_page = c.call("callees", addrs=address, limit=1)[0]
            assert not target_page["more"]
            assert [v["addr"] for v in target_page["callees"]] == [c.exports["shared_target"]]
            exported = c.call("export_funcs", addrs=hex(func), format="json")["functions"][0]
            assert int(exported["size"], 16) == size
        indirect = c.exports["indirect_only"]
        indirect_middle = hex(int(indirect, 16) + 1)
        for address, expected in ((indirect_middle, indirect), (hex(other + 1), hex(other))):
            row = c.call("func_profile", addrs=address)["data"][0]
            assert (row["addr"], row["callee_count"]) == (expected, 2)
            tag = c.call("classify_functions", addrs=address)["data"][0]
            assert (tag["addr"], tag["type"]) == (expected, "complex")
        assert c.call("callees", addrs=indirect)[0]["callees"] == []
        survey = c.call("survey_binary")
        entry = next(v for v in survey["interesting_functions"] if v["addr"] == indirect)
        assert (entry["type"], entry["callee_count"]) == ("complex", 2)
        leaf_count = int(c.python("""
import idautils, idc
print(sum(not any(idc.print_insn_mnem(ea) == 'call' for ea in idautils.FuncItems(f)) for f in idautils.Functions()))
"""))
        assert survey["call_graph_summary"]["leaf_functions_count"] == leaf_count
        component = c.call("analyze_component", addrs=[hex(owner), hex(other), c.exports["shared_target"]])
        assert c.exports["shared_value"] in {row["addr"] for row in component["shared_globals"]}
        assert len(component["internal_call_graph"]["edges"]) == 2
        summary = c.call("analyze_function", addr=c.exports["shared_target"])
        assert {n.lstrip("_") for n in summary["callers"]} == {"owner", "other_owner"}
        root, recursive = c.exports["graph_root"], c.exports["recursive"]

        def graph(entry, **limits):
            page = c.call("callgraph", roots=entry, **limits)[0]
            assert page["error"] is None
            nodes = {v["addr"]: v["depth"] for v in page["nodes"]}
            edges = {(v["from"], v["to"]) for v in page["edges"]}
            assert len(edges) == len(page["edges"])
            assert all(a in nodes and b in nodes for a, b in edges)
            return page, nodes, edges

        assert graph(root, max_depth=0)[1:] == ({root: 0}, set())
        assert graph(root, max_depth=1)[2] == {(root, hex(owner)), (root, recursive)}
        assert graph(hex(int(recursive, 16) + 1))[2] == {(recursive, recursive)}
        full, nodes, edges = graph(root, max_depth=2)
        assert nodes[c.exports["shared_target"]] == 2
        assert len(edges) == 4 and not full["truncated"]
        limited, _, _ = graph(root, max_edges_per_func=1)
        assert limited["per_func_capped"]
        assert graph(root, max_nodes=2)[0]["limit_reason"] == "nodes"
        assert graph(root, max_edges=1)[0]["limit_reason"] == "edges"
        # Both ECX as a register and [ECX] as a phrase have SDK value 1 on x86.
        operand_hits = query(func=owner, mnem="mov", op1=1)["matches"]
        assert {int(r["addr"], 16) for r in operand_hits} == {owner + 5, tail + 3}

        cursor = {"offset": 1}
        seen = []
        empty_pages = 0
        while cursor is not None:
            page = query(func=owner, count=1, max_scan_insns=1, **cursor)
            seen.extend(int(r["addr"], 16) for r in page["matches"])
            empty_pages += not page["matches"]
            previous = cursor
            cursor = page["next_cursor"]
            if cursor and "resume_from" in previous:
                assert int(cursor["resume_from"], 16) > int(previous["resume_from"], 16)
        assert empty_pages > 0 and seen == sorted(addresses)[1:]
        # The immediate bytes inside MOV EDX, 11223344h can also be decoded
        # as instructions when a range starts in the middle of that item.
        assert not query(start=owner + 1, end=owner + 5)["matches"]
        c.python(f"""
import ida_bytes as b
assert b.del_items({owner}, b.DELIT_SIMPLE, 5)
assert b.create_byte({owner}, 5)
""")
        assert not query(start=owner, end=owner + 5)["matches"]


def test_noreturn_epilogue_after_terminal_call(build):
    with live_session(build("decomp_noreturn_epilogue")) as c:
        terminal = int(c.exports["terminal_call"], 16)
        # Keep the compiler epilogue inside the function even if IDA's initial
        # analysis ended the function immediately after the nonreturning call.
        c.types(terminal_loop="void __cdecl __noreturn f(void)",
                terminal_call="void __cdecl __noreturn f(void)",
                conditional_terminal="void __cdecl __noreturn f(void)")
        c.python(f"""
import idc, ida_bytes as b, ida_funcs as f, ida_ua, ida_auto
ea = {terminal}
for addr in (ea + 5, ea + 6):
 if not b.is_code(b.get_flags(addr)):
  assert ida_ua.create_insn(addr)
if f.get_func(ea).end_ea != ea + 7:
 assert f.set_func_end(ea, ea + 7)
ida_auto.auto_wait()
assert idc.print_insn_mnem(ea + 6) == 'retn' and f.get_func(ea + 6).start_ea == ea
""")
        def returns(name):
            return c.scan(addrs=c.exports[name], kinds="noreturn")["findings"]
        assert not returns("terminal_call")
        assert len(returns("conditional_terminal")) == 1
        # A recorded pointer into the epilogue supplies another possible entry.
        c.python(f"""
import ida_xref as x, ida_bytes as b, idc
slot={int(c.exports["storage"], 16)}
if not b.is_head(b.get_flags(slot)):
 assert b.create_dword(slot, 4), (hex(slot), hex(b.get_flags(slot)))
assert x.add_dref(slot, {terminal + 6}, x.dr_O | x.XREF_USER), (hex(slot), idc.get_item_head(slot), idc.get_item_size(slot))
""")
        assert len(returns("terminal_call")) == 1
        c.types(terminal_call="void __stdcall __noreturn f(int argument)")
        def mismatches():
            return c.scan(addrs=c.exports["terminal_call"], kinds="call_signature")["findings"]
        assert any("RET pops" in f["evidence"] for f in mismatches())
        c.python(f"import ida_xref as x; x.del_dref({int(c.exports['storage'], 16)}, {terminal + 6})")
        assert not any("RET pops" in f["evidence"] for f in mismatches())


@pytest.mark.parametrize("architecture", ["x86", "x64"])
def test_return_cast_ucrt_heap_signatures(build, architecture):
    with live_session(build("decomp_ucrt_heap", architecture)) as c:
        c.declare("struct Product { unsigned width, height; };")
        signatures = {
            "malloc_base": "size_t n",
            "calloc_base": "size_t n, size_t size",
            "realloc_base": "void *block, size_t n",
            "recalloc_base": "void *block, size_t n, size_t size",
            "aligned_malloc_base": "size_t n, size_t alignment",
            "aligned_offset_malloc_base": "size_t n, size_t alignment, size_t offset",
            "aligned_realloc_base": "void *block, size_t n, size_t alignment",
            "aligned_recalloc_base": "void *block, size_t n, size_t size, size_t alignment",
            "aligned_offset_realloc_base": "void *block, size_t n, size_t alignment, size_t offset",
            "aligned_offset_recalloc_base": "void *block, size_t n, size_t size, size_t alignment, size_t offset",
            "malloc_base_probe": "size_t n",
        }
        prototypes = {}
        for name, args in signatures.items():
            prototypes[name] = f"void *__cdecl f({args})"
            prototypes["use_" + name] = f"Product *__cdecl f({args})"
        c.types(**prototypes)

        def findings(name):
            return c.scan(addrs=c.exports["use_" + name], kinds="return_cast")["findings"]

        assert findings("malloc_base_probe")
        for name in signatures.keys() - {"malloc_base_probe"}:
            assert not findings(name), (name, c.code("use_" + name))
        c.types(malloc_base="void *__cdecl f(unsigned short size)",
                realloc_base="void *__cdecl f(size_t value, size_t size)",
                calloc_base="void *__cdecl f(size_t size)")
        for name in ("malloc_base", "calloc_base", "realloc_base"):
            assert findings(name), (name, c.code("use_" + name))
        if architecture == "x64":
            c.types(malloc_base="void *__cdecl f(size_t size, ...)")
            assert findings("malloc_base")
        else:
            c.types(stdcall_provider="void *__stdcall f(size_t size)",
                    use_stdcall_provider="Product *__cdecl f(size_t size)")
            c.python(f"""
import ida_name
assert ida_name.set_name({c.exports['malloc_base']}, "original_heap_provider")
assert ida_name.set_name({c.exports['stdcall_provider']}, "__malloc_base")
""")
            assert findings("stdcall_provider")


def test_simd_casts_on_library_byte_buffers(build):
    with live_session(build("decomp_simd_buffers")) as c:
        ea = c.exports["copy_bytes"]
        c.python("""
import idc
idc.import_type(-1, "__m128i")
""")
        c.types(copy_block="void __cdecl f(__m128i *dst, const __m128i *src)",
                copy_bytes="void *__cdecl f(void *dst, const void *src, size_t count)")
        def casts(kinds="argument_type"):
            return [r for r in c.scan(addrs=ea, kinds=kinds)["findings"] if r["rule"] == "argument_type"]
        assert [r["status"] for r in casts()] == ["review", "review"]
        c.python(f"""
import ida_name, ida_funcs
assert ida_name.set_name({ea}, "_memmove")
""")
        assert [r["status"] for r in casts()] == ["review", "review"]
        c.python(f"""
import ida_funcs
f = ida_funcs.get_func({ea})
f.flags |= ida_funcs.FUNC_LIB
assert ida_funcs.update_func(f)
""")
        assert [r["status"] for r in casts()] == ["remnant", "remnant"]
        assert not casts("prototypes")
        c.types(copy_bytes="void *__cdecl f(void *dst, void *src, size_t count)")
        assert [r["status"] for r in casts()] == ["review", "review"]
        c.declare("struct BufferRecord { unsigned width, height; };")
        c.types(copy_block="void __cdecl f(BufferRecord *dst, const BufferRecord *src)",
                copy_bytes="void *__cdecl f(void *dst, const void *src, size_t count)")
        assert [r["status"] for r in casts()] == ["review", "review"]


def test_record_cast_at_an_explicit_array_end(build):
    with live_session(build("decomp_array_end")) as c:
        c.declare("struct Row { int key, value; };", "struct Next { int a, b, c; };")
        first, end = (int(c.exports[n], 16) for n in ("rows", "following"))
        assert first + 24 == end
        c.edit("set_type", edits=[
            {"kind": "global", "addr": hex(first), "ty": "Row[3]"},
            {"kind": "global", "addr": hex(end), "ty": "Next"},
        ])
        c.types(span="int __cdecl f(Row *first, Row *end)", one="int __cdecl f(Row *item)",
                sum="int __cdecl f(Row *p)")
        addrs = [c.exports[n] for n in ("bounds", "sum", "other")]

        def conflicts():
            return {r["function"] for r in c.scan(addrs=addrs, kinds="type_conflict")["findings"]}

        assert conflicts() == set(addrs)
        locations = ast.literal_eval(c.python(f"""
import idautils, idc, ida_offset, ida_nalt, ida_auto
locations = []
for caller in {addrs!r}:
    pairs = [(ea, n) for ea in idautils.FuncItems(int(caller, 16)) for n in range(2)
             if idc.get_operand_type(ea, n) == idc.o_imm and idc.get_operand_value(ea, n) == {end}]
    assert len(pairs) == 1, (caller, pairs)
    ea, n = pairs[0]
    assert ida_offset.op_offset(ea, n, ida_nalt.REF_OFF32, {first}, 0, 24)
    locations.append(ea)
ida_auto.auto_wait()
print(locations)
"""))
        assert conflicts() == {c.exports["other"]}
        rows = c.verify_findings(RECOVERY_CASES["array_bounds"], addrs=addrs, kinds="array_end")["findings"]
        assert {int(r["ea"], 16) for r in rows} == set(locations[:2]), rows
        assert all(r["status"] == "remnant" and "rows[3]" in r["evidence"]
                   and "following" in r["evidence"] for r in rows)
        assert not c.scan(addrs=addrs[:2], kinds="layout")["counts"].get("array_end")
        assert c.scan(addrs=addrs[:2], kinds="layout", include_remnants=True)["counts"]["array_end"] == 2
        c.declare("struct OtherRow { int a, b; };")
        c.edit("set_type", edits={"kind": "global", "addr": hex(first), "ty": "OtherRow[3]"})
        assert not c.scan(addrs=addrs, kinds="array_end")["findings"]
        assert c.exports["sum"] in conflicts()


def test_split_stack_local_preview_rollback_retry_and_reopen(build, tmp_path):
    saved = tmp_path / "lifetimes.i64"
    with live_session(build("decomp_stack_lifetimes")) as c:
        ea = c.exports["reused"]
        c.types(inspect="int __cdecl f(void *const *slot)", reused="void *__cdecl f(void *first, void *second)")
        name, site, other = ast.literal_eval(c.python(f"""
import ida_hexrays as h, idautils, idc
cf = h.decompile({ea}, None, h.DECOMP_NO_CACHE)
cf.get_pseudocode()
writes = [(i.ea, i.cexpr.x.v.idx) for i in cf.treeitems
          if i.op == h.cot_asg and i.cexpr.x.op == h.cot_var and cf.get_lvars()[i.cexpr.x.v.idx].is_stk_var()]
pair = next([(a, i) for a, i in writes if i == idx] for _, idx in writes if sum(i == idx for _, i in writes) == 2)
print((cf.get_lvars()[pair[0][1]].name, hex(pair[1][0]), hex(next(a for a, i in writes if i != pair[0][1]))))
"""))
        def locals_now():
            return c.call("list_locals", addr=ea)["locals"]
        old = next(v for v in locals_now() if v["name"] == name)
        typed, = c.call("set_type", edits={"kind": "local", "addr": ea, "local_id": old["local_id"], "ty": "void *"})
        assert typed["ok"] and typed["name_before"] == old["name"]
        assert typed["name_after"] == next(v["name"] for v in locals_now() if v["local_id"] == typed["local_id"])
        args = {"addr": ea, "local": old["local_id"], "at": site}
        before = locals_now()
        preview = c.call("split_stack_local", **args, preview=True)
        assert preview["preview"] and preview["original"]["local_id"] == old["local_id"]
        assert preview["new"]["split_at"] == site and preview["new"]["local_id"] != old["local_id"]
        usage = preview["uses_after"]
        assert any(u["access"] == "read" and u["expression"] == preview["new"]["name"]
                   and u["local_id"] == preview["new"]["local_id"] for u in usage["uses"])
        assert {u["local_id"] for u in usage["uses"]} == {old["local_id"], preview["new"]["local_id"]}
        joins = {b["start"] for b in usage["blocks"] if len(b["predecessors"]) > 1 and b["in_cycle"]}
        assert any(u["block"] in joins and u["local_id"] == preview["new"]["local_id"] for u in usage["uses"])
        paged = c.call("split_stack_local", **args, preview=True, use_limit=1)["uses_after"]
        assert paged["next_offset"] == 1 and paged["uses"] == usage["uses"][:1]
        assert locals_now() == before
        with pytest.raises(AssertionError, match="instruction head"):
            c.call("split_stack_local", **dict(args, at=hex(int(site, 16) + 1)))
        with pytest.raises(AssertionError, match="different stack local"):
            c.call("split_stack_local", **dict(args, at=other))
        # Simulate the SDK accepting a flag without materializing a new lifetime.
        c.python("import ida_hexrays as h; h._test_modify = h.modify_user_lvar_info; h.modify_user_lvar_info = lambda *a: True")
        try:
            with pytest.raises(AssertionError, match="confirm two distinct"):
                c.call("split_stack_local", **args)
        finally:
            c.python("import ida_hexrays as h; h.modify_user_lvar_info = h._test_modify; del h._test_modify")
        assert locals_now() == before
        result = c.call("split_stack_local", **args)
        assert result["ok"] and not result["preview"]
        new_id = result["new"]["local_id"]
        assert new_id == preview["new"]["local_id"]
        assert c.call("split_stack_local", **args)["already_split"]
        c.edit("set_type", edits={"kind": "local", "addr": ea, "local_id": new_id, "ty": "char *"})
        c.call("rename", batch={"local": {"func_addr": ea, "old": new_id, "new": "later_pointer"}})
        assert "later_pointer" in c.code("reused")
        save_and_verify(c, saved)
    with live_session(saved) as c:
        fresh = {v["local_id"]: v for v in c.call("list_locals", addr=ea)["locals"]}
        assert fresh[old["local_id"]]["type"] == "void *"
        assert (fresh[new_id]["name"], fresh[new_id]["type"], fresh[new_id]["split_at"]) == ("later_pointer", "char *", site)


def test_record_pointer_return_on_a_null_path(build):
    with live_session(build("decomp_null_return")) as c:
        c.declare("struct Allocation { unsigned marker; unsigned words[8]; };",
                  "struct PixelBuffer { void *pixels; int pitch; };")
        c.types(get_input="Allocation *__cdecl f(void)",
                guard_null="PixelBuffer *__cdecl f(void)",
                guard_other="PixelBuffer *__cdecl f(int mode)",
                replace_null="PixelBuffer *__cdecl f(Allocation *p, Allocation *replacement)",
                guard_nonnull="PixelBuffer *__cdecl f(Allocation *p)")
        for name in ("guard_null", "guard_other"):
            c.edit("set_type", edits={"kind": "local", "addr": c.exports[name],
                                      "variable": "result", "ty": "Allocation *"})
        for name in ("guard_other", "replace_null", "guard_nonnull", "guard_null"):
            findings = c.scan(addrs=c.exports[name], kinds="type_conflict")["findings"]
            code = c.code(name)
            if name in ("guard_null", "guard_other"):
                assert "return (PixelBuffer *)result;" in code, code
            assert bool(findings) == (name != "guard_null"), (name, code, findings)


def test_type_conflict_checks_every_zero_offset_union_arm(build):
    with live_session(build("decomp_evidence")) as c:
        c.declare(
            "struct PublicFile { void *reserved; };",
            "struct Range { unsigned low, high; };",
            "struct Stream { union { char *bytes; PublicFile public_file; }; unsigned flags; };",
            "struct Buffer { union { int tag; PublicFile files[2]; } header; };",
            "struct NonPrefix { unsigned tag; union { int value; PublicFile file; }; };",
            "struct Indirect { PublicFile *file; };",
        )
        c.types(consume="int __cdecl f(PublicFile *value)")
        for record, conflict in (("Stream", False), ("Buffer", False),
                                 ("NonPrefix", True), ("Indirect", True), ("Range", True)):
            c.types(forwarded=f"int __cdecl f({record} *stream)")
            findings = c.scan(addrs=c.exports["forwarded"], kinds="type_conflict")["findings"]
            assert bool(findings) == conflict, (record, c.code("forwarded"), findings)
            if conflict:
                assert record in findings[0]["evidence"] and "PublicFile" in findings[0]["evidence"]


def test_arm64_direct_callees_use_the_processor_module(tmp_path, monkeypatch):
    llvm = Path(os.environ.get("LLVM_BIN", r"C:\Program Files\LLVM\bin"))
    clang, linker = llvm / "clang.exe", llvm / "lld-link.exe"
    if not clang.is_file() or not linker.is_file():
        pytest.skip("requires clang and lld-link with the AArch64 target")
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    subprocess.run(
        [clang, "--target=aarch64-pc-windows-msvc", "-O1", "-fno-stack-protector",
         "-c", FIXTURES / "decomp_callbacks.c", "-o", "arm.obj"],
        cwd=tmp_path, check=True,
    )
    subprocess.run(
        [linker, "/dll", "/noentry", "/nodefaultlib", "/out:arm.dll", "arm.obj"],
        cwd=tmp_path, check=True,
    )
    with live_session(tmp_path / "arm.dll") as c:
        page = c.call("callees", addrs=c.exports["direct_call"])[0]
        assert [row["addr"] for row in page["callees"]] == [c.exports["accumulate"]]
        assert not page["more"]
        summary = c.call("analyze_function", addr=c.exports["accumulate"])
        assert "direct_call" in summary["callers"]


def test_comparison_findings_omit_named_enum_operands(build):
    with live_session(build("decomp_switch_labels", optimization="/Od")) as c:
        c.declare("enum Choice { SmallA=3, SmallB=5, SmallC=7, LargeA=601, LargeB=701, LargeC=801 };")
        for name, values in (("large_comparisons", [601, 701, 801]), ("small_comparisons", [3, 5, 7])):
            ea = c.exports[name]
            c.types(**{name: "unsigned __cdecl f(int key, unsigned value)"})
            def findings():
                return c.scan(kinds="untyped_constant", addrs=ea)["findings"]
            rows = findings()
            assert len(rows) == 1 and str(values) in rows[0]["evidence"], (rows, c.code(name))
            for i, value in enumerate(values):
                c.python(f"""
import ida_hexrays as h, ida_bytes
cf = h.decompile({ea})
cf.get_pseudocode()
sites = set()
for item in cf.treeitems:
    if item.op not in (h.cot_eq, h.cot_ne):
        continue
    for literal in (item.cexpr.x, item.cexpr.y):
        if literal.op == h.cot_num and literal.numval() == {value}:
            sites.add((literal.ea, ord(literal.n.nf.opnum)))
assert sites
for addr, op in sites:
    nf = h.number_format_t(op)
    nf.flags = ida_bytes.enum_flag()
    nf.props = chr(h.NF_FIXED | h.NF_VALID)
    nf.type_name = 'Choice'
    cf.numforms[h.operand_locator_t(addr, op)] = nf
cf.save_user_numforms()
h.mark_cfunc_dirty({ea})
""")
                rows = findings()
                if i < 2:
                    assert len(rows) == 1 and str(values[i + 1:]) in rows[0]["evidence"]
                else:
                    assert not rows


def test_switch_enum_format_requires_named_case_values(build):
    with live_session(build("decomp_switch_labels", optimization="/Od")) as c:
        site = c.exports["integer_codes"]
        for type_name, count in (("PartialCase", 4), ("CompleteCase", 5)):
            members = ", ".join(f"{type_name}{v}={v}" for v in range(65, 65 + count))
            c.declare(f"enum {type_name} {{ {members} }};")
            c.python(f"""import ida_bytes as b,ida_hexrays as h
ea={site}
cf=h.decompile(ea);cf.get_pseudocode()
sw=next(i for i in cf.treeitems if i.op==h.cit_switch)
op=ord(sw.cinsn.cswitch.mvnf.nf.opnum)
nf=h.number_format_t(op);nf.flags=b.enum_flag();nf.props=chr(h.NF_FIXED|h.NF_VALID);nf.type_name={type_name!r}
key=h.operand_locator_t(sw.ea,op)
if key in cf.numforms: del cf.numforms[key]
cf.numforms[key]=nf
cf.save_user_numforms();h.mark_cfunc_dirty(ea)""")
            rows = c.scan(addrs=site, kinds="untyped_constant")["findings"]
            listing = c.code("integer_codes")
            assert f"case {type_name}65:" in listing
            if count == 4:
                assert len(rows) == 1 and f"case {type_name}69:" not in listing
            else:
                assert not rows and f"case {type_name}69:" in listing


def test_switch_findings_follow_displayed_case_labels(build):
    with live_session(build("decomp_switch_labels")) as c:
        c.types(
            letters="unsigned __cdecl letters(char key, unsigned value);",
            signed_codes="unsigned __cdecl signed_codes(int key, unsigned value);",
            integer_codes="unsigned __cdecl integer_codes(int key, unsigned value);",
            mixed_codes="unsigned __cdecl mixed_codes(char key, unsigned value);",
        )
        # Exercise both user-selected formatting and Hex-Rays defaults.
        c.python(f"""
import ida_bytes
import ida_hexrays as h
for ea, flags in (({c.exports['integer_codes']}, ida_bytes.dec_flag()),
                  ({c.exports['mixed_codes']}, ida_bytes.char_flag())):
    cf = h.decompile(ea)
    cf.get_pseudocode()
    item = next(i for i in cf.treeitems if i.op == h.cit_switch)
    op = ord(item.cinsn.cswitch.mvnf.nf.opnum)
    nf = h.number_format_t(op)
    nf.flags = flags
    nf.props = chr(h.NF_FIXED | h.NF_VALID)
    forms = h.user_numforms_t()
    forms[h.operand_locator_t(item.ea, op)] = nf
    h.save_user_numforms(ea, forms)
    h.mark_cfunc_dirty(ea, False)
""")
        for name, first_label in (
            ("letters", "'A'"), ("signed_codes", "-5"), ("integer_codes", "65"),
            ("mixed_codes", r"'\x1E'"),
        ):
            code = c.code(name)
            assert f"case {first_label}:" in code, code
            findings = c.scan(kinds="untyped_constant", addrs=c.exports[name])["findings"]
            if name == "letters":
                assert findings == []
            else:
                assert len(findings) == 1, findings
                assert first_label in findings[0]["evidence"].split("values: ")[1]


@pytest.mark.skipif(not HEADLESS, reason="exercises the idalib worker lifecycle")
def test_headless_close_persists_edits(build):
    binary = build("decomp_scan")
    with live_session(binary) as client:
        ea = next(iter(client.exports.values()))
        client.python(
            f"import ida_bytes\nassert ida_bytes.set_cmt({ea}, 'headless close', False)"
        )
        database = Path(
            client.python(
                "import ida_loader\nprint(ida_loader.get_path(ida_loader.PATH_TYPE_IDB))"
            )
        )
    assert database.is_file()
    with live_session(database, load_exports=False) as client:
        assert (
            client.python(f"import ida_bytes\nprint(ida_bytes.get_cmt({ea}, False))")
            == "headless close"
        )


def test_rename_auto_named_function_keeps_function_tree(build, tmp_path):
    src = build("decomp_scan")
    saved = tmp_path / "function-tree.i64"
    with live_session(src) as c:
        ea = next(iter(c.exports.values()))
        c.python(f"""import idc, ida_bytes, ida_name, ida_dirtree as dt
assert ida_name.set_name({ea}, "", ida_name.SN_NOWARN)
assert not ida_bytes.has_user_name(ida_bytes.get_flags({ea}))
assert not dt.get_std_dirtree(dt.DIRTREE_FUNCS).isdir('/vibe')
""")
        row = c.call("rename", batch={"func": {"addr": ea, "name": "restored_function"}})["func"][0]
        assert row["ok"]
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        c.python(f"""import idc, ida_dirtree as dt
tree = dt.get_std_dirtree(dt.DIRTREE_FUNCS)
assert idc.get_name({ea}) == "restored_function"
assert tree.resolve_path("/restored_function").idx == {ea}
assert not tree.isdir("/vibe")
""")


def test_local_tools_follow_current_database_with_a_warm_cache(build):
    with live_session(build("decomp_record64", "x64", "/O1")) as c:
        ea = c.exports["transform"]
        rows = c.call("list_locals", addr=ea)["locals"]
        old = next(v for v in rows if v["name"] and not v["argument"] and v["width"] == 4)
        c.python(f"""import ida_hexrays as h
cf = h.decompile({ea})
cf.get_pseudocode()
var = next(v for v in cf.get_lvars() if v.name == {old["name"]!r})
settings = h.lvar_uservec_t()
h.restore_user_lvar_settings(settings, {ea})
entry = h.lvar_saved_info_t()
entry.ll = h.lvar_locator_t(var.location, var.defea)
entry.name = "updated_distance"
settings.lvvec.push_back(entry)
h.save_user_lvar_settings({ea}, settings)
""")
        current = c.call("list_locals", addr=ea)["locals"]
        assert next(v["name"] for v in current if v["local_id"] == old["local_id"]) == "updated_distance"
        rejected = c.call("set_type", edits={"kind": "local", "addr": ea, "variable": old["name"], "ty": "unsigned int"})
        assert rejected[0].get("error") and not rejected[0].get("ok"), rejected
        rename = {"func_addr": ea, "old": "updated_distance", "new": "current_distance"}
        assert c.call("rename", batch={"local": rename})["local"][0]["ok"]
        c.edit("set_type", edits={"kind": "local", "addr": ea, "local_id": old["local_id"],
                                  "variable": "current_distance", "ty": "unsigned int"})
        assert "current_distance" in c.code("transform")


def test_rename_duplicate_local_settings(build, tmp_path):
    src = build("decomp_record64", "x64", "/O1")
    saved = tmp_path / "duplicate-locals.i64"
    with live_session(src) as c:
        ea = c.exports["transform"]
        c.python(f"""import ida_hexrays as h
cf = h.decompile({ea})
cf.get_pseudocode()
var = next(v for v in cf.get_lvars() if v.name and not v.is_arg_var)
settings = h.lvar_uservec_t()
h.restore_user_lvar_settings(settings, {ea})
for name in ("early_name", "late_name"):
    entry = h.lvar_saved_info_t()
    entry.ll = h.lvar_locator_t(var.location, var.defea)
    entry.name = name
    entry.type = var.type()
    entry.cmt = name + "_comment"
    settings.lvvec.push_back(entry)
h.save_user_lvar_settings({ea}, settings)
h.mark_cfunc_dirty({ea})
""")
        body = c.code("transform")
        old = next(n for n in ("early_name", "late_name") if re.search(rf"\b{n}\b", body))
        edit = {"func_addr": ea, "old": old, "new": "case_distance"}
        local_id = next(v["local_id"] for v in c.call("list_locals", addr=ea)["locals"] if v["name"] == old)
        batch = [dict(edit, old=local_id + "x"), dict(edit, old=local_id, new="temp_distance")]
        rejected, renamed = c.call("rename", batch={"local": batch})["local"]
        assert not rejected["ok"] and renamed["ok"]
        assert c.call("rename", batch={"local": dict(edit, old=local_id, new=old)})["local"][0]["ok"]
        assert c.call("rename", batch={"local": edit})["local"][0]["ok"]
        assert "case_distance" in c.code("transform")
        c.edit("set_type", edits={"kind": "local", "addr": ea,
                                  "variable": "case_distance", "ty": "unsigned int"})
        save_and_verify(c, saved)
    with live_session(saved) as c:
        assert "case_distance" in c.code("transform")
        records = c.python(f"""import ida_hexrays as h, ida_typeinf as ti
settings = h.lvar_uservec_t()
h.restore_user_lvar_settings(settings, {ea})
assert all(s.type.equals_to(ti.tinfo_t('unsigned int')) for s in settings.lvvec if s.name == 'case_distance')
print(sorted(s.cmt for s in settings.lvvec if s.name == "case_distance"))
""")
        assert ast.literal_eval(records) == ["early_name_comment", "late_name_comment"]
        cleared = c.call("rename", batch={"local": dict(edit, old=local_id, new="")})
        assert cleared["local"][0]["ok"]
        assert c.python(f"""import ida_hexrays as h
u = h.lvar_uservec_t()
h.restore_user_lvar_settings(u, {ea})
entries = [s for s in u.lvvec if s.cmt in ('early_name_comment', 'late_name_comment')]
assert len(entries) == 2 and all(not s.name and str(s.type) == 'unsigned int' for s in entries)
print('cleared')
""") == "cleared"


@pytest.mark.parametrize("architecture", ["x86", "x64"])
def test_infer_types_preserves_declarations_and_rejects_non_items(build, architecture):
    with live_session(build("decomp_callsite", architecture)) as c:
        data = c.exports["active_kernel"]
        fn = c.exports["one_value"]
        c.declare("typedef int (__fastcall *Unary)(int);", "union Kernels { Unary unary; };")
        c.edit("set_type", edits={"kind": "global", "addr": data, "ty": "volatile Kernels"})
        c.types(one_value="unsigned int __cdecl one_value(unsigned int value)")
        insn = c.python(f"import idautils\nprint(hex(list(idautils.FuncItems({fn}))[1]))")
        queries = [data, fn, "0x0", hex(int(data, 16) + 1), insn]
        c.server._refresh_tools()
        rows = c.call("infer_types", addrs=queries)["result"]
        assert [row["addr"] for row in rows] == queries
        stored = [c.python(f"import idc\nprint(idc.get_type({ea}))") for ea in (data, fn)]
        assert "volatile" in stored[0] and "unsigned" in stored[1]
        assert [row["inferred_type"] for row in rows[:2]] == stored
        assert all(row["method"] == "existing" and row["confidence"] == "high" for row in rows[:2])
        for row in rows[2:]:
            assert row["inferred_type"] is None and row["method"] is None and row["confidence"] == "none"


@pytest.mark.parametrize("architecture", ["x86", "x64"])
def test_callsite_prototype_is_local_and_persistent(build, tmp_path, architecture):
    src = build("decomp_callsite", architecture)
    saved = tmp_path / "callsite.i64"
    with live_session(src) as c:
        c.declare("typedef int (__fastcall *Unary)(int);",
                  "typedef int (__fastcall *Ternary)(int, int, int);",
                  "union Kernels { Unary unary; Ternary ternary; };")
        c.edit("set_type", edits={"kind": "global", "addr": c.exports["active_kernel"], "ty": "Kernels"})
        c.edit("set_type", edits={"kind": "global", "addr": c.exports["pending_kernel"], "ty": "volatile Kernels"})
        c.edit("set_type", edits={"kind": "function", "addr": c.exports["set_handlers"],
                                 "signature": "void __cdecl set_handlers(Unary first, Ternary second)"})
        stores = ast.literal_eval(c.python(
            "import idautils, idc\n"
            f"print([hex(ea) for ea in idautils.FuncItems({c.exports['set_handlers']}) "
            f"if {c.exports['pending_kernel']} in idautils.DataRefsFrom(ea) "
            "and idc.print_insn_mnem(ea) == 'mov'])"
        ))
        assert len(stores) == 2
        def store_expression(client, addr):
            rows = client.call("union_selection", addr=addr)["expressions"]
            assert len(rows) == 1, (addr, client.code("set_handlers"), rows)
            return rows[0]
        first_member = store_expression(c, stores[0])["selected"]
        second_store = store_expression(c, stores[1])
        selected = 1 - second_store["selected"]
        changed = c.call("union_selection", addr=stores[1],
                         expression_id=second_store["expression_id"], member_index=selected)
        assert changed["changed"] and changed["member"]["index"] == selected
        assert store_expression(c, stores[0])["selected"] == first_member
        def find_call(name):
            return c.python(f"import idautils, idc\n"
                            f"print(hex(next(e for e in idautils.FuncItems({c.exports[name]}) "
                            "if idc.print_insn_mnem(e) == 'call')))")
        first, third = find_call("one_value"), find_call("three_values")
        raw = find_call("raw_value")
        c.declare("struct RawSlot { int tag; void *address; };")
        c.types(raw_value="int __cdecl f(RawSlot *slot, int value)")
        def raw_findings(rule):
            return c.scan(kinds=rule, addrs=c.exports["raw_value"])["findings"]
        assert any("lacks a function prototype" in r["evidence"] for r in raw_findings("call_signature"))
        invalid = c.call("set_type", edits={"kind": "callsite", "addr": raw,
                                             "signature": "int f(int value)"})
        assert "requires ty with a function pointer" in invalid[0]["error"]
        assert raw_findings("call_signature")
        c.edit("set_type", edits={"kind": "callsite", "addr": raw, "ty": "Unary"})
        assert not raw_findings("call_signature")
        assert raw_findings("callback_prototype")
        def inspect(client, at):
            return client.python(f"import ida_nalt, ida_typeinf\n"
                                 f"t=ida_typeinf.tinfo_t()\nprint(ida_nalt.get_op_tinfo(t,{at},0),str(t))")
        first_before = inspect(c, first)
        edit = {"kind": "callsite", "addr": third, "ty": "Ternary"}
        (row,) = c.call("set_type", edits=edit)
        assert row["ok"] and row["argument_count"] == 3 and ".ternary(" in row["expression"]
        rejected = c.call("set_type", edits=[dict(edit, ty="int"), dict(edit, addr=c.exports["active_kernel"])])
        assert all("error" in r for r in rejected)
        assert inspect(c, first) == first_before
        save_and_verify(c, saved)
    with live_session(saved) as c:
        assert [store_expression(c, addr)["selected"] for addr in stores] == [first_member, selected]
        assert inspect(c, third) == "True Ternary" and inspect(c, first) == first_before
        assert ".ternary(" in c.code("three_values") and ".unary(" in c.code("one_value")


def test_callsite_reports_rendered_enum(build):
    with live_session(build("decomp_callsite")) as c:
        caller = c.exports["enum_caller"]
        site, callee = c.python(f"import idautils,idc\nea=next(e for e in idautils.FuncItems({caller}) "
                                "if idc.print_insn_mnem(e)=='call')\n"
                                "print(hex(ea),hex(idc.get_operand_value(ea,0)))").split()
        c.declare("enum MouseCode { MouseValue = 28 }; enum KeyCode { EnterKey = 28 };")
        c.edit("set_type", edits=dict(kind="function", addr=callee,
                                      signature="int __cdecl f(MouseCode value);"))
        for enum in ("KeyCode", "MouseCode"):
            row, = c.call("set_type", edits=dict(kind="callsite", addr=site,
                                                 ty=f"int (__cdecl *)({enum})", preview=True))
            assert row["ok"] and "MouseValue" in row["expression"]
            if enum == "KeyCode":
                assert row["enum_argument_mismatches"] == [
                    dict(index=0, parameter_type="KeyCode", expression_type="MouseCode")]
            else:
                assert "enum_argument_mismatches" not in row


def test_callsite_reports_rendered_pointer(build):
    with live_session(build("decomp_callsite")) as c:
        caller = c.exports["separate_caller"]
        site, callee = c.python(f"import idautils,idc\nea=next(e for e in idautils.FuncItems({caller}) "
                                "if idc.print_insn_mnem(e)=='call')\n"
                                "print(hex(ea),hex(idc.get_operand_value(ea,0)))").split()
        c.declare("struct GenericSlot { int value; }; struct WidgetSlot { void *value; };")
        for address, record in [(callee, "GenericSlot"), (caller, "WidgetSlot")]:
            c.edit("set_type", edits=dict(kind="function", addr=address,
                                          signature=f"int __cdecl f({record} *slot);"))
        for record in ("WidgetSlot", "GenericSlot"):
            row, = c.call("set_type", edits=dict(kind="callsite", addr=site,
                                                 ty=f"int (__cdecl *)({record} *)", preview=True))
            assert row["ok"]
            if record == "WidgetSlot":
                assert row["pointer_argument_mismatches"] == [
                    dict(index=0, parameter_type="WidgetSlot *", expression_type="GenericSlot *")]
            else:
                assert "pointer_argument_mismatches" not in row


def test_callsite_reports_shared_machine_call(build):
    with live_session(build("decomp_callsite", "x86")) as c:
        addr = c.exports["shared_call"]
        jump, site = c.python(f"import idautils,idc\nprint(' '.join(hex(e) for e in idautils.FuncItems({addr}) "
                              "if idc.print_insn_mnem(e) in ('jmp', 'call')))").split()
        edit = dict(kind="callsite", addr=jump, ty="int (__stdcall *)(int,int,int,int)")
        row, = c.call("set_type", edits=edit)
        assert f"shared machine call at {site}" in row["error"]
        assert c.call("set_type", edits=dict(edit, addr=site, preview=True))[0]["ok"]


@pytest.mark.parametrize("architecture", ["x86", "x64"])
def test_callsite_discarded_scalar_return(build, architecture):
    with live_session(build("decomp_callsite", architecture)) as c:
        addr = c.exports["discard_value"]
        site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) "
                        "if idc.print_insn_mnem(e)=='call')))")
        c.declare("typedef int (__fastcall *DiscardedUnary)(int value);")
        edit = dict(kind="callsite", addr=site, ty="DiscardedUnary")
        def stored():
            return c.python(f"import ida_nalt,ida_typeinf as t\nv=t.tinfo_t()\n"
                            f"print(str(v) if ida_nalt.get_op_tinfo(v,{site},0) else '-')")
        before = stored()
        for preview in (True, False):
            row, = c.call("set_type", edits=dict(edit, preview=preview))
            assert row["ok"] and row["argument_count"] == 1
            assert row["applied"] != preview
            assert stored() == (before if preview else "DiscardedUnary")
            assert row.get("discarded_return_type") == "int"


@pytest.mark.parametrize("architecture", ["x86", "x64"])
def test_callsite_type_on_tail_jump(build, tmp_path, architecture):
    path = build("decomp_tailcall", architecture, "/O2")
    saved = tmp_path / "tailcall.i64"
    with live_session(path) as c:
        c.declare("typedef int (__cdecl *TailHandler)(int value);")
        c.types(tail_value="int __cdecl f(int value)")
        c.edit("set_type", edits={"kind": "global", "addr": "tail_handler", "ty": "void *"})
        tail = c.exports["tail_value"]
        switch = c.exports["branch_value"]
        jump = c.python(f"""import idautils, ida_idp, ida_ua, ida_nalt
def jumps(fn):
    found = []
    insn = ida_ua.insn_t()
    for addr in idautils.FuncItems(fn):
        if ida_ua.decode_insn(insn, addr) and ida_idp.is_indirect_jump_insn(insn):
            found.append(addr)
    return found
target, = jumps({tail})
branch, = [addr for addr in jumps({switch}) if ida_nalt.get_switch_info(addr)]
print(hex(target), hex(branch))
""")
        target, branch = jump.split()
        edit = {"kind": "callsite", "addr": target, "ty": "TailHandler"}
        row, = c.call("set_type", edits=edit)
        assert row.get("ok") and row["argument_count"] == 1, row
        bad, = c.call("set_type", edits=dict(edit, addr=branch))
        assert "error" in bad
        assert c.python(f"import ida_nalt, ida_typeinf as t\nprint(ida_nalt.get_op_tinfo(t.tinfo_t(), {branch}, 0))") == "False"
        assert not c.scan(kinds="call_signature", addrs=tail)["findings"]
        save_and_verify(c, saved)
    with live_session(saved) as c:
        assert c.python(f"import ida_nalt, ida_typeinf as t\na=t.tinfo_t()\nassert ida_nalt.get_op_tinfo(a,{target},0)\nprint(a)") == "TailHandler"
        assert not c.scan(kinds="call_signature", addrs=tail)["findings"]


def save_and_verify(c, path):
    result = c.call("idb_save", path=str(path))
    assert result["ok"] and path.is_file(), result


def test_repeated_in_place_saves_preserve_sparse_flags(build, tmp_path):
    import shutil

    src = build("decomp_packed_bits.cpp", "x86", native_entry="check_fixture")
    saved = tmp_path / "source.i64"
    with live_session(src) as c:
        addr = c.exports["sparse_data"]
        c.python(f"""import idaapi, ida_bytes as b, idc
assert b.change_storage_type({addr}, {addr} + 4, idaapi.STT_MM) == 0
assert idc.set_name({addr}, "sparseMarker")
""")
        c.declare("struct SparsePair { unsigned short first; unsigned short second; };")
        c.edit("set_type", edits={"kind": "global", "addr": addr, "ty": "SparsePair"})
        save_and_verify(c, saved)

    read_sparse = f"""import ida_bytes as b, idc
print((idc.get_name({addr}), b.get_item_size({addr}), idc.get_type({addr}), [b.get_full_flags({addr}+i) for i in range(4)]))
"""
    with live_session(saved) as c:
        expected = ast.literal_eval(c.python(read_sparse))
        assert expected[:2] == ("sparseMarker", 4) and all(expected[3])
        assert expected[2].removeprefix("struct ") == "SparsePair"
        for i, args in enumerate(({}, {"path": str(saved)})):
            entry = c.exports["read_delta"]
            assert c.call("set_comments", items={"addr": entry, "comment": f"Save {i}"})[0]["ok"]
            assert c.call("idb_save", **args)["ok"]
            snapshot = tmp_path / f"save-{i}.i64"
            shutil.copyfile(saved, snapshot)
            with live_session(snapshot) as copy:
                assert ast.literal_eval(copy.python(read_sparse)) == expected
                assert copy.python(f"import idc\nprint(idc.get_cmt({entry}, 0))") == f"Save {i}"


def test_comments_preserve_orphans_and_unicode(build, tmp_path):
    src = build("decomp_callsite", "x86")
    saved = tmp_path / "comments.i64"
    text = "Счётчик — 測試 ✓"
    note = "Дополнение — ё"
    with live_session(src) as c:
        entry = c.exports["raw_value"]
        addr = c.python(f"""import idautils, idc, ida_hexrays as h
cf = h.decompile({entry})
tl = h.treeloc_t()
tl.ea = {entry} - 1
tl.itp = h.ITP_SEMI
cf.set_user_cmt(tl, 'keep orphan')
cf.save_user_cmts()
print(hex(next(e for e in idautils.FuncItems({entry}) if idc.print_insn_mnem(e) == 'call')))
""")
        (row,) = c.call("set_comments", items={"addr": addr, "comment": text})
        assert row["ok"] and row["disassembly"] and row["decompiler"]
        for ea, scope in ((entry, "func"), (addr, "line")):
            edit = {"addr": ea, "scope": scope, "comment": note}
            assert c.call("append_comments", items=edit)[0]["appended"]
            assert c.call("append_comments", items=edit)[0]["skipped"]
        save_and_verify(c, saved)
    with live_session(saved) as c:
        c.python(f"""import idc, ida_hexrays as h, ida_lines
cf = h.decompile({entry})
lines = [ida_lines.tag_remove(l.line) for l in cf.get_pseudocode()]
assert idc.get_cmt({addr}, 0) == {text!r} + '\\n' + {note!r}
assert idc.get_func_cmt({entry}, 0) == {note!r}
assert any({text!r} in line for line in lines)
assert any(k.ea == {entry}-1 and v.c_str() == 'keep orphan' for k,v in cf.user_cmts.items())
""")
        assert c.call("set_comments", items={"addr": addr, "comment": ""})[0]["decompiler"]
        c.python(f"""import idc, ida_hexrays as h
cf = h.decompile({entry}, None, h.DECOMP_NO_CACHE)
cf.get_pseudocode()
assert not idc.get_cmt({addr}, 0)
assert [(k.ea, v.c_str()) for k,v in cf.user_cmts.items()] == [({entry}-1, 'keep orphan')]
""")


def test_comments_on_instructions_sharing_a_pseudocode_location(build, tmp_path):
    saved = tmp_path / "shared-comments.i64"
    with live_session(build("decomp_comment_anchors", "x86")) as c:
        entry = c.exports["shared_line"]
        c.types(shared_line="int __cdecl f(int (__cdecl *callback)(void))")
        addresses = ast.literal_eval(c.python(f"""import idautils, idc, ida_hexrays as h
cf = h.decompile({entry})
cf.get_pseudocode()
mapping = cf.get_eamap()
call = next(e for e in idautils.FuncItems({entry}) if idc.print_insn_mnem(e) == 'call')
anchor = mapping[call][0].ea
aliases = [e for e in idautils.FuncItems({entry}) if {entry} < e < call
           and e in mapping and mapping[e][0].op != h.cit_block and mapping[e][0].ea == anchor]
print([hex(e) for e in aliases[:2] + [anchor]])
"""))
        assert len(addresses) == 3
        texts = ["first snapshot", "вторая запись\n測試", "call-site note"]
        result = c.call("set_comments", items=[
            {"addr": address, "comment": text, "show_placement": i < 2}
            for i, (address, text) in enumerate(zip(addresses, texts))
        ])
        assert all(row["decompiler"] for row in result)
        body = c.code("shared_line")
        assert all(line in body for text in texts for line in text.splitlines()), body
        assert all(row["decompiler_addr"] == addresses[-1] for row in result)
        assert "placement" not in result[2]
        for row, note in zip(result[:2], texts):
            placement = row["placement"]
            assert placement["matching_lines"] == 1
            snippet = placement["examples"][0]
            assert snippet["line"] > 0 and note.splitlines()[0] in snippet["text"]
        save_and_verify(c, saved)
    with live_session(saved) as c:
        c.call("set_comments", items={"addr": addresses[0], "comment": "edited snapshot"})
        c.call("set_comments", items={"addr": addresses[2], "comment": ""})
        body = c.code("shared_line")
        assert "edited snapshot" in body and "вторая запись" in body and "測試" in body
        assert "first snapshot" not in body and "call-site note" not in body
        c.call("set_comments", items={"addr": addresses[1], "comment": ""})
        body = c.code("shared_line")
        assert "edited snapshot" in body and "вторая запись" not in body
        c.call("set_comments", items={"addr": addresses[0], "comment": ""})
        assert "edited snapshot" not in c.code("shared_line")
        # A comment placed directly in Hex-Rays has no disassembly owner.
        c.python(f"""import ida_hexrays as h
cf = h.decompile({entry}, None, h.DECOMP_NO_CACHE)
tl = h.treeloc_t()
tl.ea = {addresses[2]}
tl.itp = h.ITP_SEMI
cf.set_user_cmt(tl, 'native statement note')
cf.save_user_cmts()
""")
        c.call("set_comments", items={"addr": addresses[1], "comment": "new instruction note"})
        body = c.code("shared_line")
        assert "native statement note" in body and "new instruction note" in body
        c.call("set_comments", items={"addr": addresses[1], "comment": ""})
        assert "native statement note" in c.code("shared_line")
        ret = c.python(f"""import idautils, idc
print(hex(next(e for e in idautils.FuncItems({entry}) if idc.print_insn_mnem(e) == 'retn')))
""")
        (row,) = c.call("set_comments", items={"addr": ret, "comment": "epilogue"})
        assert not row["ok"] and row["disassembly"] and not row["decompiler"]
        assert "INS_EPILOG" not in row["error"]


@pytest.mark.parametrize("architecture", ["x86", "x64"])
def test_exported_function_prototypes_round_trip(build, architecture):
    with live_session(build("decomp_callsite", architecture)) as c:
        src, dst = c.exports["raw_value"], c.exports["one_value"]
        for signature in (
            "int __cdecl f(int first)",
            "void *__stdcall f(unsigned int size)",
            "int __cdecl f(int (__stdcall *fn)(int), ...)",
            "int (__cdecl *__cdecl f(int a))(int b)",
        ):
            c.edit("set_type", edits={"kind": "function", "addr": src, "signature": signature})
            def prototype(ea):
                return c.call("export_funcs", addrs=ea, format="prototypes")["functions"][0]["prototype"]
            original = prototype(src)
            c.edit("set_type", edits={"kind": "function", "addr": dst, "signature": original})
            assert prototype(dst) == original
        for invalid in ("int (__cdecl *)(int)", "not a declaration", "int __cdecl("):
            assert c.call("set_type", edits={"kind": "function", "addr": dst,
                                            "signature": invalid})[0].get("error")
            assert prototype(dst) == original


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_declare_stack_overlap_preserves_members(build, arch):
    with live_session(build("decomp_callsite", arch)) as c:
        addr = c.exports["raw_value"]
        c.python(f"""import ida_frame, ida_funcs, ida_typeinf
fn = ida_funcs.get_func({addr})
assert ida_frame.set_frame_size(fn, fn.frsize + 32, fn.frregs, fn.argsize)
""")
        def declare(offset, name, ty):
            return c.call("declare_stack", items=dict(addr=addr, offset=hex(offset), name=name, ty=ty))[0]

        assert declare(0, "frame_first", "int")["ok"]
        assert declare(4, "frame_second", "int")["ok"]
        def snapshot():
            return c.call("stack_frame", addrs=addr)

        before = snapshot()
        for offset, ty, conflict in [(0, "double", "frame_second"), (1, "char", "frame_first")]:
            rejected = declare(offset, "unexpected_rename", ty)
            assert conflict in rejected["error"] and not rejected.get("ok"), rejected
            assert snapshot() == before
        assert declare(0, "renamed_first", "unsigned int")["ok"]
        assert snapshot() != before


def test_external_function_signature_survives_reopen(build, tmp_path):
    src = build("decomp_callsite", "x86")
    saved = tmp_path / "external.i64"
    with live_session(src) as c:
        c.python("""import ida_segment, ida_name, ida_bytes, ida_nalt, ida_typeinf
assert ida_segment.add_segm(0, 0x30000000, 0x30001000, "host_image", "CODE")
assert ida_name.set_name(0x30000010, "host_log")
assert ida_name.set_name(0x30000020, "host_data")
assert ida_bytes.create_dword(0x30000020, 4)
assert ida_name.set_name(0x30000040, "host_pointer")
assert ida_nalt.set_tinfo(0x30000040, ida_typeinf.tinfo_t("void *"))
""")
        signature = "int __cdecl f(const char *format, ...)"
        rows = c.call("set_type", edits=[{"kind": "function", "addr": hex(ea), "signature": signature}
                                         for ea in (0x30000010, 0x30000020, 0x30000030, 0x30000040)])
        assert rows[0]["external"] and rows[0]["ok"]
        assert all(r.get("error") for r in rows[1:])
        c.edit("set_type", edits={"kind": "function", "addr": "0x30000010", "signature": signature})
        code = c.python(f"""import idautils, ida_bytes
print(hex(next(e for e in idautils.FuncItems({c.exports['raw_value']})
               if ida_bytes.get_item_size(e) >= 2)))
""")
        for ea in (int(code, 16) + 1, 0x30000021, 0x30000010):
            rejected = c.call("set_type", edits={"kind": "global", "addr": hex(ea), "ty": "int"})
            assert rejected[0].get("error") and not rejected[0].get("ok"), rejected
        c.edit("set_type", edits={"kind": "global", "addr": "0x30000020", "ty": "unsigned int"})
        save_and_verify(c, saved)
    with live_session(saved) as c:
        c.python(f"""import ida_nalt, ida_funcs, ida_typeinf, ida_bytes
ea = 0x30000010
t = ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t, ea) and ida_nalt.is_userti(ea)
assert t.is_func() and t.is_vararg_cc()
assert not ida_bytes.is_loaded(ea) and not ida_funcs.get_func(ea)
assert ida_nalt.is_userti(0x30000020) and not ida_nalt.is_userti(0x30000030)
assert ida_bytes.get_item_head({code}+1) == {code} and not ida_nalt.get_tinfo(t, {code}+1)
assert ida_bytes.get_item_head(0x30000021) == 0x30000020 and not ida_nalt.get_tinfo(t, 0x30000021)
assert ida_nalt.get_tinfo(t, 0x30000040) and t.is_ptr()
""")


@pytest.mark.parametrize("architecture", ["x86", "x64"])
@pytest.mark.parametrize("optimization", ["/O1", "/O2"])
def test_restore_inheritance_and_nested_arrays(
    build, tmp_path, architecture, optimization
):
    src = build("decomp_inheritance.cpp", architecture, optimization)
    saved = tmp_path / "restored.i64"
    with live_session(src) as c:
        c.verify_findings({"read_sensor": "raw_fields", "virtual_sample": "raw_fields"})
        if architecture == "x86":
            c.verify_findings({"virtual_sample": "virtual_slot"}, kinds="virtual_calls")
        else:
            # MS x64 already has this and value in RCX and EDX. A virtual call
            # and a nullary callback can compile to the same instructions.
            virtual_ea = c.exports["virtual_sample"]
            free_ea = c.exports["free_sample"]
            assert (
                c.python(
                    "import ida_bytes, ida_funcs\n"
                    "def body(ea):\n"
                    "    return ida_bytes.get_bytes(ea, ida_funcs.get_func(ea).end_ea - ea)\n"
                    f"print(body({virtual_ea}) == body({free_ea}))"
                )
                == "True"
            )
        assert not c.scan(kinds="virtual_slot", addrs=c.exports["free_sample"])[
            "findings"
        ]
        method_cc = "__thiscall" if architecture == "x86" else "__fastcall"
        invalid = "struct Broken { int x ?; };"
        rejected, accepted = c.call(
            "declare_type", decls=[invalid, "struct Header { int field_0; };"]
        )
        assert rejected["decl"] == invalid and "error" in rejected
        assert accepted["ok"]
        callback = "typedef int (__cdecl *SensorCallback)(int device, int channel);"
        assert c.call("declare_type", decls=callback) == [{"decl": callback, "ok": True}]
        assert c.python(
            "import ida_typeinf as ti\n"
            "details = ti.func_type_data_t()\n"
            "fn = ti.tinfo_t('SensorCallback').get_pointed_object()\n"
            "print(fn.get_func_details(details), len(details))"
        ) == "True 2"
        variadic = "typedef int (__cdecl *VariadicHandler)(...);"
        rejected, accepted = c.call("declare_type", decls=[invalid, variadic], language="c++")
        assert rejected["decl"] == invalid and "error" in rejected
        assert accepted == {"decl": variadic, "ok": True}
        assert c.python(
            "import ida_typeinf as ti\n"
            "details = ti.func_type_data_t()\n"
            "fn = ti.tinfo_t('VariadicHandler').get_pointed_object()\n"
            "print(fn.get_func_details(details), len(details), fn.is_vararg_cc())"
        ) == "True 0 True"
        c.declare(
            "typedef Header SensorHeader;",
            "struct __cppobj Counter : Header { int field_4; };",
            "struct Channel { int field_0; };",
            "struct Point { short x, field_2; };",
            "struct Packet { Point points[3]; unsigned serial; };",
            "struct Payload { Packet batches[2]; };",
            "struct __cppobj Sensor : Counter, Channel { Payload payload; };",
            "struct __cppobj Recorder : Counter { unsigned long flags; };",
            "struct Scaler; struct ScalerMethods { "
            f"int ({method_cc} *sample)(const Scaler *, int); }};",
            "struct Scaler { const ScalerMethods *methods; };",
            "struct __cppobj Meter : Scaler { int bias; };",
            "struct CallbackTable { int (__cdecl *sample)(void); };",
            "struct CallbackHost { const CallbackTable *methods; int bias; };",
        )
        c.types(
            read_tag="int __cdecl f(const Header *header)",
            read_gain="int __cdecl f(const Channel *channel)",
            read_recorder="unsigned long __cdecl f(const Recorder *recorder)",
            read_sensor="int __cdecl f(const Sensor *sensor)",
            primary_base="int __cdecl f(const Sensor *sensor)",
            secondary_base="int __cdecl f(const Sensor *sensor)",
            forward_sensor="int __cdecl f(const Recorder *recorder)",
            from_header="int __cdecl f(const SensorHeader *header)",
            indexed_point="int __cdecl f(const Sensor *sensor, unsigned batch, unsigned point)",
            virtual_sample="int __cdecl f(const Meter *meter, int value)",
            free_sample="int __cdecl f(const CallbackHost *host)",
        )
        fields = c.verify_findings(
            {"indexed_point": "field_type", "read_sensor": "field_type"},
            kinds="field_type",
        )

        def field_names(function):
            return {
                f["evidence"].removeprefix("Access to placeholder member ")
                for f in fields["findings"]
                if f["function"] == c.exports[function]
            }

        assert field_names("indexed_point") == {"Point.field_2"}
        assert field_names("read_sensor") == {
            "Header.field_0",
            "Counter.field_4",
            "Channel.field_0",
            "Point.field_2",
        }
        conflict = c.scan(kinds="type_conflict")["findings"]
        assert {f["function"] for f in conflict} == {c.exports["forward_sensor"]}, (
            conflict,
            c.code("primary_base"),
            c.code("secondary_base"),
            c.code("forward_sensor"),
        )
        c.declare(
            "struct Header { int tag; };",
            "struct __cppobj Counter : Header { int count; };",
            "struct Channel { int gain; };",
            "struct Point { short x, y; };",
        )
        c.types(forward_sensor="int __cdecl f(const Sensor *sensor)")
        adjusted = re.search(
            r"^\s*(v\d+) = &sensor->Channel;", c.code("secondary_base"), re.M
        )
        if adjusted:
            renamed = c.call(
                "rename",
                batch={
                    "local": {
                        "func_addr": c.exports["secondary_base"],
                        "old": adjusted[1],
                        "new": "channel",
                    }
                },
            )
            assert renamed["local"][0]["ok"], renamed

        def verify_restored(client):
            bases = client.python(
                "import ida_typeinf as ti\n"
                "record = ti.tinfo_t()\n"
                "assert record.get_named_type(None, 'Sensor')\n"
                "print([(str(m.type), m.offset // 8) for m in record.iter_udt() if m.is_baseclass()])"
            )
            assert ast.literal_eval(bases) == [("Counter", 0), ("Channel", 8)]
            fixed = client.code("read_sensor")
            indexed = client.code("indexed_point")
            recorder = client.code("read_recorder")
            assert "recorder->count" in recorder and "recorder->flags" in recorder
            assert all(
                name in fixed for name in ("tag", "count", "gain", "points[2].y")
            ), fixed
            assert "payload.batches[batch].points[point].y" in indexed, indexed
            assert "&sensor->Channel" in client.code("secondary_base")
            virtual = client.code("virtual_sample")
            assert (
                "methods->sample(meter, value)" in virtual and "meter->bias" in virtual
            ), virtual
            assert "methods->sample()" in client.code("free_sample")
            assert client.scan()["findings"] == []

        verify_restored(c)
        save_and_verify(c, saved)
    with live_session(saved) as c:
        verify_restored(c)


@pytest.mark.parametrize("architecture", ["x86", "x64"])
@pytest.mark.parametrize("optimization", ["/O1", "/O2"])
def test_restore_advanced_cpp(build, tmp_path, architecture, optimization):
    src = build(
        "decomp_advanced_cpp.cpp",
        architecture,
        optimization,
        native_entry="check_fixture",
    )
    saved = tmp_path / "restored.i64"
    with live_session(src) as c:
        c.verify_findings(
            {
                "read_left": "raw_fields",
                "read_right": "raw_fields",
                "narrow_sample": "pointer_stride",
                "wide_sample": "pointer_stride",
                "both_paths": "raw_fields",
                "scoped_read": "local_name",
            }
        )
        method_cc = "__thiscall" if architecture == "x86" else "__fastcall"
        c.declare(
            "struct BranchMap { int self_delta, shared_delta; };",
            "struct LeftView { const BranchMap *vbtable; int left; };",
            "struct RightView { const BranchMap *vbtable; int right; };",
            "struct DiamondBody { LeftView left; RightView right; int pivot; };",
            "struct SharedView { int shared; }; struct DiamondView { DiamondBody body; SharedView common; };",
            "struct NarrowCell { unsigned short tag; short sample; };",
            "struct WideCell { unsigned short tag; int sample; };",
            "struct NarrowBlock { unsigned sequence; NarrowCell cells[3]; };",
            "struct WideBlock { unsigned sequence; WideCell cells[5]; };",
            "union Payload { unsigned code; int number; unsigned field_2; };",
            "struct Tagged { unsigned kind; unsigned int payload; };",
            "struct Prefix { int prefix; }; struct Tail { int bias; };",
            "struct __cppobj Receiver : Prefix, Tail {};",
            "struct MemberAction { "
            f"int ({method_cc} *code)(const Tail *, int); int adjust; }};",
        )
        c.types(
            read_left="int __cdecl f(const LeftView *arm)",
            read_right="int __cdecl f(const RightView *arm)",
            both_paths="int __cdecl f(const DiamondView *object)",
            narrow_sample="int __cdecl f(const NarrowBlock *block, unsigned index)",
            wide_sample="int __cdecl f(const WideBlock *block, unsigned index)",
            mask_bits="unsigned __cdecl f(const Tagged *record)",
            direct_number="int __cdecl f(const Payload *payload)",
            invoke_member="int __cdecl f(const Receiver *object, MemberAction action, int value)",
            scoped_read="int __cdecl f(volatile int *count, int input)",
        )

        def select_member(function, wanted):
            entry = c.exports[function]
            heads = ast.literal_eval(
                c.python(f"import idautils\nprint(list(idautils.FuncItems({entry})))")
            )
            accesses = [
                (ea, row)
                for ea in heads
                for row in c.call("union_selection", addr=hex(ea))["expressions"]
            ]
            ((ea, row),) = accesses
            member = next(m for m in row["members"] if m["name"] == wanted)
            if row["selected"] != member["index"]:
                changed = c.call(
                    "union_selection",
                    addr=hex(ea),
                    expression_id=row["expression_id"],
                    member_index=member["index"],
                )
                assert changed["changed"] and changed["member"] == member

        # The nested and pointer accesses select members independently, at the same byte offset.
        # Cache the scalar field before changing its type in the shared record.
        cached = c.python(f"import ida_hexrays as h, ida_lines as l\n"
                          f"cf = h.decompile({c.exports['mask_bits']})\n"
                          "print(' '.join(l.tag_remove(p.line) for p in cf.get_pseudocode()))")
        assert "payload" in cached and "payload." not in cached
        c.edit("set_type", edits={"kind": "field", "struct": "Tagged", "field": "payload",
                                  "expected_type": "unsigned int", "ty": "Payload"})
        select_member("mask_bits", "field_2")
        select_member("direct_number", "field_2")
        unions = [c.exports[name] for name in ("mask_bits", "direct_number")]
        rows = c.scan(addrs=unions, kinds="field_type")["findings"]
        assert {r["function"] for r in rows} == set(unions), rows
        assert all("Payload.field_2" in r["evidence"] for r in rows)
        select_member("direct_number", "number")
        assert not c.scan(addrs=c.exports["direct_number"], kinds="field_type")[
            "findings"
        ]
        # Keep a placeholder at index zero to check the inverse case after reopening.
        c.declare("union Payload { unsigned field_0; int number; unsigned mask; };")
        body = c.code("scoped_read")
        locals_by_rhs = {"*count": "observed_count", "input < 0": "negative"}
        renames = [
            {
                "func_addr": c.exports["scoped_read"],
                "old": local,
                "new": locals_by_rhs[rhs],
            }
            for local, rhs in re.findall(
                r"^\s*(v\d+) = (\*count|input < 0);", body, re.M
            )
        ]
        if renames:
            results = c.call("rename", batch={"local": renames})
            assert all(row["ok"] for row in results["local"]), results
        # In this function the SDK accepts "result" but then drops the name.
        # Both that failure and an argument-name collision must preserve the prior edit.
        for unavailable in ("result", "input"):
            refused = c.call(
                "rename",
                batch={
                    "local": {
                        "func_addr": c.exports["scoped_read"],
                        "old": "observed_count",
                        "new": unavailable,
                    }
                },
            )["local"][0]
            assert not refused["ok"] and refused["error"], refused
            assert "return observed_count" in c.code("scoped_read")

        verify_advanced_cpp(c, architecture)
        save_and_verify(c, saved)
    with live_session(saved) as c:
        verify_advanced_cpp(c, architecture)


def verify_advanced_cpp(c, architecture):
    roots = c.code("both_paths")
    assert all(
        term in roots
        for term in ("&object->body.left", "&object->body.right", "object->body.pivot")
    ), roots
    for side in ("left", "right"):
        body = c.code("read_" + side)
        assert "arm->vbtable->shared_delta" in body and "arm->" + side in body, body
    for name in ("narrow_sample", "wide_sample"):
        body = c.code(name)
        assert all(
            "block->cells[index]." + field in body for field in ("tag", "sample")
        ), body
    layout = c.python(
        "import ida_typeinf as ti\n"
        "def member_layout(name, member):\n"
        "    t = ti.tinfo_t()\n"
        "    assert t.get_named_type(None, name)\n"
        "    return t.get_size(), t.get_udm(member)[1].offset // 8\n"
        "print([member_layout('NarrowCell','sample'), member_layout('WideCell','sample'), "
        "member_layout('DiamondView','common'), member_layout('DiamondBody','right')])"
    )
    pointer_size = 4 if architecture == "x86" else 8
    assert ast.literal_eval(layout) == [
        (4, 2),
        (8, 4),
        (6 * pointer_size, 5 * pointer_size),
        (5 * pointer_size, 2 * pointer_size),
    ]
    action = "action." if architecture == "x86" else "action->"
    member = c.code("invoke_member")
    assert action + "code(" in member and "object + " + action + "adjust" in member, (
        member
    )
    assert "record->payload.mask" in c.code("mask_bits")
    assert "payload->number" in c.code("direct_number")
    scope = c.code("scoped_read")
    assert (
        "observed_count = *count" in scope
        and "++*count" in scope
        and "return observed_count" in scope
    ), scope
    assert not c.scan(addrs=list(c.exports.values()))["findings"]


@pytest.mark.parametrize("architecture", ["x86", "x64"])
@pytest.mark.parametrize("optimization", ["/O1", "/O2"])
def test_packed_records_nested_unions_and_bitfields(
    build, tmp_path, architecture, optimization
):
    src = build(
        "decomp_packed_bits.cpp",
        architecture,
        optimization,
        native_entry="check_fixture",
    )
    saved = tmp_path / "restored.i64"
    flags = "struct Flags { unsigned kind:3; signed int delta:6; unsigned count:12; unsigned ready:1; unsigned spare:10; };"
    signatures = {
        "read_delta": "int __cdecl f(const Flags *flags)",
        "read_count": "unsigned __cdecl f(const Flags *flags)",
        "update_count": "void __cdecl f(Flags *flags, unsigned count)",
        "read_subset": "unsigned __cdecl f(const Flags *flags)",
        "opaque_count": "unsigned __cdecl f(const unsigned *word)",
        "packet_code": "unsigned __cdecl f(const Packet *packet, unsigned index)",
        "packet_tail": "int __cdecl f(const Packet *packet)",
    }
    with live_session(src) as c:
        c.declare(
            flags.replace("delta:", "field_3:").replace("count:", "field_9:"),
            ("union PointerWidths { void *__ptr32 narrow; void *__ptr64 wide; "
             + ("void __far *segmented;" if architecture == "x86" else "") + " };"),
            "struct WideBits { unsigned __int64 low:9; signed __int64 balance:51; unsigned __int64 high:4; };",
            "struct SplitBits { unsigned lead:3; unsigned :0; signed int active:1; unsigned repeats:9; };",
            "union InnerWord { unsigned code; unsigned field_0; }; union OuterWord { InnerWord inner; unsigned raw; };",
            "struct __attribute__((packed)) Packet { unsigned char version; Flags flags; OuterWord slots[2]; short tail; };",
        )
        c.types(**signatures)
        c.edit(
            "set_type",
            edits=[
                {"kind": "global", "addr": c.exports[name], "ty": typ}
                for name, typ in (
                    ("packet_data", "Packet"),
                    ("wide_data", "WideBits"),
                    ("split_data", "SplitBits"),
                    ("zero_data", "Flags"),
                )
            ],
        )
        rows = c.scan(addrs=[c.exports[n] for n in signatures], kinds="field_type")[
            "findings"
        ]
        expected = {
            "read_delta": ("field_3", 3, 6),
            "read_count": ("field_9", 9, 12),
            "update_count": ("field_9", 9, 12),
        }
        assert {r["function"] for r in rows} == {c.exports[n] for n in expected}, rows
        for name, (field, start, width) in expected.items():
            assert any(
                r["function"] == c.exports[name]
                and f"Flags.{field} at bit {start}, width {width}" in r["evidence"]
                for r in rows
            ), rows

        packet_code = c.exports["packet_code"]
        heads = ast.literal_eval(
            c.python(f"import idautils\nprint(list(idautils.FuncItems({packet_code})))")
        )
        addresses = [
            hex(ea)
            for ea in heads
            if c.call("union_selection", addr=hex(ea))["expressions"]
        ]
        (union_ea,) = addresses
        for union, choice, suffix in (
            ("InnerWord", "field_0", ".inner.field_0"),
            ("OuterWord", "raw", ".raw"),
            ("OuterWord", "inner", ".inner.code"),
            ("InnerWord", "field_0", ".inner.field_0"),
        ):
            expressions = c.call("union_selection", addr=union_ea)["expressions"]
            (row,) = [row for row in expressions if row["union"] == union]
            member = next(m for m in row["members"] if m["name"] == choice)
            result = c.call(
                "union_selection",
                addr=union_ea,
                expression_id=row["expression_id"],
                member_index=member["index"],
            )
            assert "slots[index]" + suffix in result["line"], result
            found = c.scan(addrs=packet_code, kinds="field_type")["findings"]
            assert [r["evidence"] for r in found] == (
                ["Access to placeholder member InnerWord.field_0"]
                if choice == "field_0"
                else []
            )
        c.declare(flags, "union InnerWord { unsigned code; unsigned mask; };")
        # A real initialized 0xFF and an untouched BSS byte can have identical
        # raw bytes in IDA. Leave the first and third bytes uninitialized.
        sparse = int(c.exports["sparse_data"], 16)
        c.edit(
            "patch",
            patches=[
                {"addr": hex(sparse + 1), "data": "FF"},
                {"addr": hex(sparse + 3), "data": "80"},
            ],
        )
        verify_packed_records(c, signatures, architecture)
        save_and_verify(c, saved)
    with live_session(saved) as c:
        verify_packed_records(c, signatures, architecture)


def verify_packed_records(c, signatures, architecture):
    packet = int(c.exports["packet_data"], 16)
    queries = [
        {"addr": hex(packet)},
        {"addr": hex(packet + 1)},
        {"addr": c.exports["wide_data"]},
        {"addr": c.exports["split_data"]},
        {"addr": c.exports["zero_data"]},
        {"addr": hex(packet + 9), "struct": "InnerWord"},
        {"addr": c.exports["sparse_data"], "struct": "OuterWord"},
        {"addr": c.exports["sparse_data"], "struct": "Flags"},
        {"addr": hex(packet + 5), "struct": "PointerWidths"},
    ]
    outer, = c.call("read_struct", queries={"addr": hex(packet + 9)})
    assert outer["struct"] == "OuterWord"
    assert [m["name"] for m in outer["members"]] == ["inner", "raw"]
    results = c.call("read_struct", queries=queries)
    assert all(r.get("members") for r in results), results
    header, flags, wide, split, zero, inner, sparse, sparse_flags, pointers = [
        {m["name"]: m for m in r["members"]} for r in results
    ]
    assert {k: (int(m["offset"], 16), m["size"]) for k, m in header.items()} == {
        "version": (0, 1),
        "flags": (1, 4),
        "slots": (5, 8),
        "tail": (13, 2),
    }
    assert [(pointers[n]["size"], pointers[n]["value"]) for n in ("narrow", "wide")] == [
        (4, "0x12345678"), (8, "0xABCDEFA012345678")
    ]
    if architecture == "x86":
        assert (pointers["segmented"]["size"], pointers["segmented"]["value"]) == (
            6, "0xEFA012345678"
        )
    assert header["tail"]["value"] == "0xFB2E (-1234)"
    assert header["slots"]["value"] == "[78 56 34 12 A0 EF CD AB]"
    assert [inner[n]["value"] for n in ("code", "mask")] == [
        "0xABCDEFA0 (2882400160)"
    ] * 2
    for members, expected in (
        (
            flags,
            {
                "kind": (0, 3, "0x5 (5)"),
                "delta": (3, 6, "0x2F (-17)"),
                "count": (9, 12, "0xA35 (2613)"),
                "ready": (21, 1, "0x1 (1)"),
                "spare": (22, 10, "0x155 (341)"),
            },
        ),
        (
            wide,
            {
                "low": (0, 9, "0x105 (261)"),
                "balance": (9, 51, "0x7FEDCBA987655 (-1250999896491)"),
                "high": (60, 4, "0xD (13)"),
            },
        ),
        (
            split,
            {
                "lead": (0, 3, "0x6 (6)"),
                "": (32, 0, None),
                "active": (32, 1, "0x1 (-1)"),
                "repeats": (33, 9, "0x155 (341)"),
            },
        ),
    ):
        assert {
            n: (m["bit_offset"], m["bit_size"], m["value"]) for n, m in members.items()
        } == expected
    assert (
        c.python(
            f"import ida_bytes\nprint(ida_bytes.is_loaded({c.exports['zero_data']}))"
        )
        == "False"
    )
    assert all(m["value"].endswith(" (0)") for m in zero.values())
    assert sparse["inner"]["value"] == "[00 FF 00 80]"
    assert sparse["raw"]["value"] == "0x8000FF00 (2147548928)"
    assert sparse_flags["delta"]["value"] == "0x20 (-32)"
    assert "packet->slots[index].inner.mask" in c.code("packet_code")
    assert "packet->tail" in c.code("packet_tail")
    assert not c.scan(addrs=[c.exports[n] for n in signatures])["findings"]


def test_restore_record_dispatch_and_names(build, tmp_path):
    src = build("decomp_scan")
    saved = tmp_path / "restored.i64"
    with live_session(src) as c:
        before = c.verify_findings(RECOVERY_CASES["record"])
        names = c.scan(kinds="names", addrs=c.exports["read_global"])
        (global_row,) = [f for f in names["findings"] if f["rule"] == "global_name"]
        assert (
            global_row["status"] == "defect"
            and global_row["function"] == c.exports["read_global"]
        )
        assert global_row["global_ea"] != global_row["function"]
        assert not any(
            f["rule"] == "raw_fields" and f["function"] == c.exports["array_sum"]
            for f in before["findings"]
        )
        schema = next(
            t
            for t in c.server._discover_ida_tools(
                InstanceRegistry().get_instance(c.instance)
            )
            if t["name"] == "decomp_scan"
        )
        jsonschema.validate(before, schema["outputSchema"])
        selectors = schema["inputSchema"]["properties"]["kinds"]["description"]
        advertised = {
            r
            for group in re.findall(r"\w+: ([a-z0-9_, ]+)", selectors)
            for r in group.split(", ")
        }
        exercised = {
            rule
            for case in RECOVERY_CASES.values()
            for rules in case.values()
            for rule in rules.split()
        }
        assert exercised == advertised
        for name in ("get_dword_4_fixture", "raw_record"):
            result = c.call(
                "rename",
                batch={"func": {"addr": c.exports["raw_record"], "name": name}},
            )
            assert result["func"][0]["ok"]
            if name == "get_dword_4_fixture":
                c.verify_findings(
                    RECOVERY_CASES["renamed"], addrs=c.exports["typed_record"]
                )
            names = c.scan(addrs=c.exports["typed_record"], kinds="function_name")
            assert bool(names["findings"]) == (name == "get_dword_4_fixture")
        assert c.scan(addrs=[])["functions_total"] == 0
        assert c.scan(kinds="partial_value", addrs=c.exports["flags"])["counts"] == {
            "partial_value": 1
        }
        assert c.scan(kinds="width", addrs=c.exports["byte_slice"])["counts"] == {
            "packed_bits": 1
        }
        assert not c.scan(kinds="virtual_calls", addrs=c.exports["array_sum"])[
            "findings"
        ]
        missing = c.call(
            "decomp_scan", addrs=["no_such_scan_symbol", c.exports["raw_record"]]
        )
        assert len(missing["errors"]) == 1 and missing["counts"]["raw_fields"] == 1
        # Reconstruct the unpaginated scan, including function pages with no matching findings.
        full = c.scan(kinds="data", limit=500)
        rows = []
        offset = 0
        while offset is not None:
            finding_offset = 0
            while finding_offset is not None:
                page = c.call(
                    "decomp_scan",
                    kinds="data",
                    offset=offset,
                    count=2,
                    finding_offset=finding_offset,
                    limit=1,
                )
                assert not page["errors"]
                rows.extend(page["findings"])
                finding_offset = page["next_finding_offset"]
            offset = page["next_offset"]
        assert rows == full["findings"] and len(rows) == full["findings_total"]
        c.declare(
            "struct Record { int tag; int left; short key; short delta; int spare; int right; };",
            "struct Object; struct MethodTable { int (__cdecl *inc)(Object *, int); int (__cdecl *dec)(Object *, int); }; struct Object { MethodTable *methods; };",
            "enum Kind { FirstKind=0x1234, SecondKind=0x8123 };",
        )
        refs = {
            f["function"]: f["subject"]
            for f in before["findings"]
            if f["rule"] == "global_name"
        }
        batch = [
            {"old": refs[c.exports[key]], "new": new}
            for key, new in [
                ("read_global", "current_state"),
                ("init_object", "arithmetic_methods"),
            ]
        ]
        named = c.call("rename", batch={"data": batch})
        assert all(r["ok"] for r in named["data"])
        c.types(
            raw_record="int __cdecl f(const Record *record)",
            typed_record="int __cdecl f(const Record *record)",
            method_a="int __cdecl f(Object *self, int value)",
            method_b="int __cdecl f(Object *self, int value)",
            array_sum="int __cdecl f(const int *values, int index)",
            byte_slice="unsigned int __cdecl f(unsigned int word, unsigned char bits)",
            dispatch="int __cdecl f(Object *self, int value)",
            flags="int __cdecl f(Kind kind)",
            init_object="void __cdecl f(Object *self)",
            odd_input="int __usercall f@<eax>(int left@<eax>, int right@<edx>)",
            read_global="unsigned int __cdecl f(void)",
            opaque="void __cdecl f(void)",
        )
        c.edit(
            "set_type",
            edits=[
                {"kind": "global", "addr": "arithmetic_methods", "ty": "MethodTable"},
                {
                    "kind": "global",
                    "addr": "current_state",
                    "ty": "volatile unsigned int",
                },
            ],
        )
        assert c.call(
            "rename",
            batch={
                "local": {
                    "func_addr": c.exports["flags"],
                    "old": "v1",
                    "new": "kind_index",
                }
            },
        )["local"][0]["ok"]

        def verify_record(client):
            for name, fragments in {
                "raw_record": ("record->left", "record->delta"),
                "dispatch": ("self->methods->dec",),
                "init_object": ("self->methods = &arithmetic_methods",),
                "read_global": ("return current_state",),
                "flags": ("SecondKind", "kind_index"),
                "array_sum": ("values[index + 2]",),
            }.items():
                body = client.code(name)
                assert all(fragment in body for fragment in fragments), (name, body)
            result = client.scan()
            assert (
                result["functions_scanned"] == before["functions_total"]
                and result["findings_total"] == 0
            )
            assert client.scan(include_remnants=True)["counts"] == {
                "packed_bits": 1,
                "partial_value": 1,
            }

        verify_record(c)
        save_and_verify(c, saved)
    with live_session(saved) as c:
        verify_record(c)


def test_unowned_code_pages_and_review(build):
    base = 0x30000000
    with live_session(build("decomp_evidence")) as c:
        c.python(f"""import ida_segment, ida_ua, ida_bytes, ida_funcs, ida_auto
b = {base}
assert ida_segment.add_segm(0, b, b + 0x40, "coverage", "CODE")
s = ida_segment.getseg(b)
s.perm = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_EXEC
assert ida_segment.update_segm(s)
for offset in (0, 8, 16, 24):
    ea = b + offset
    ida_bytes.put_bytes(ea, bytes([0x90, 0xc3]))
    assert ida_ua.create_insn(ea) and ida_ua.create_insn(ea+1)
assert ida_funcs.add_func(b+8, b+10)
assert ida_funcs.append_func_tail(ida_funcs.get_func(b+8), b+24, b+26)
assert ida_bytes.create_byte(b+4, 1)
assert ida_segment.add_segm(0, b+0x100, b+0x110, "nonexec", "DATA")
ida_bytes.put_bytes(b+0x100, bytes([0xc3]))
assert ida_ua.create_insn(b+0x100)
""")
        args = dict(kinds="unowned_code", code_start=hex(base), count=100)
        first = c.call("decomp_scan", **args, limit=1)
        assert first["counts"] == {"unowned_code": 2}
        assert first["next_finding_offset"] == 1
        assert first["findings"][0]["end_ea"] == hex(base+2)
        second = c.call("decomp_scan", **args, finding_offset=1)
        assert second["findings"][0]["ea"] == hex(base+16)
        assert second["next_finding_offset"] is None
        cursor = hex(base)
        found = []
        while cursor:
            page = c.call("decomp_scan", kinds="unowned_code", code_start=cursor, count=1)
            assert page["code_spans_scanned"] == 1 and not page["errors"]
            found.extend(row["ea"] for row in page["findings"])
            cursor = page["next_code_start"]
        assert found == [hex(base), hex(base+16)]
        c.call("review_finding", action="record", rule="unowned_code", addr=hex(base),
               note="Verified synthetic bytes")
        assert c.call("decomp_scan", **args)["reviewed_omitted"] == 1
        c.python(f"import ida_bytes\nida_bytes.patch_byte({base+1}, 0xcb)")
        assert c.call("decomp_scan", **args)["findings"][0]["review_state"] == "reopened"
        c.python(f"import ida_funcs\nassert ida_funcs.add_func({base}, {base+2})")
        assert [r["ea"] for r in c.call("decomp_scan", **args)["findings"]] == [hex(base+16)]
        long_start = base + 0x1000
        c.python(f"""import ida_segment, ida_ua, ida_bytes
b = {long_start}
assert ida_segment.add_segm(0, b, b + 257, "long_range", "CODE")
ida_bytes.put_bytes(b, bytes([0x90]) * 257)
for ea in range(b, b + 257):
    assert ida_ua.create_insn(ea)
""")
        page = c.call("decomp_scan", kinds="unowned_code", code_start=hex(long_start), count=1)
        assert page["findings"][0]["end_ea"] == page["next_code_start"] == hex(long_start+256)
        last = c.call("decomp_scan", kinds="unowned_code", code_start=page["next_code_start"], count=1)
        assert last["findings"][0]["end_ea"] == hex(long_start+257)
        assert last["next_code_start"] is None


def test_unnamed_database_globals(build, tmp_path):
    src = build("decomp_evidence")
    saved = tmp_path / "named-globals.i64"
    base = 0x30000000
    with live_session(src) as c:
        assert not c.scan(kinds="names", addrs=c.exports["fetch"])["findings"]
        absolute = c.scan(kinds="absolute_memory", addrs=c.exports["fetch_limit"])
        assert [f["status"] for f in absolute["findings"]] == ["review"], absolute
        c.python(f"""import ida_segment, ida_bytes, ida_name, ida_nalt, ida_xref, idautils
ea = {base}
assert ida_segment.add_segm(0, ea, ea + 0x100, "test_globals", "DATA")
assert ida_bytes.create_dword(ea, 4)
assert ida_bytes.create_dword(ea+4, 4)
assert ida_bytes.create_dword(ea+8, 4)
assert ida_name.set_name(ea+8, "existing_total")
assert not ida_name.get_ea_name(ea+4) and not list(idautils.DataRefsTo(ea+4))
assert ida_segment.add_segm(0, 0x300, 0x400, "test_bss", "BSS")
assert ida_bytes.create_dword(0x3fc, 4)
ida_bytes.put_bytes(ea+16, b"example\\0")
assert ida_bytes.create_strlit(ea+16, 8, ida_nalt.STRTYPE_C)
ida_bytes.put_bytes(ea+32, b">>\\0")
assert ida_bytes.create_strlit(ea+32, 3, ida_nalt.STRTYPE_C)
assert ida_xref.add_dref(ea+8, ea+32, ida_xref.dr_O)
assert ida_name.get_ea_name(ea+32).startswith("asc_")
assert ida_xref.add_dref(ea+8, ea, ida_xref.dr_O)
assert ida_name.get_ea_name(ea).startswith("dword_")
""")
        scoped = c.scan(kinds="names", addrs=c.exports["fetch"])
        assert [
            f["global_ea"] for f in scoped["findings"] if f["rule"] == "global_name"
        ] == ["0x3fc"]

        # The default database pass reaches objects which have no ctree or xref.
        def globals_in_db(client):
            cursor = ""
            found = set()
            while True:
                page = client.scan(kinds="globals", global_start=cursor, limit=500)
                assert page["next_finding_offset"] is None
                found.update(row["global_ea"] for row in page["findings"])
                cursor = page["next_global_start"]
                if cursor is None:
                    return found

        all_globals = globals_in_db(c)
        assert {hex(base), hex(base + 4), "0x3fc"} <= all_globals
        assert not ({hex(base + 8), hex(base + 16), hex(base + 32)} & all_globals)
        args = dict(kinds="globals", global_start=hex(base), count=2, limit=1)
        first = c.call("decomp_scan", **args)
        second = c.call(
            "decomp_scan", **args, finding_offset=first["next_finding_offset"]
        )
        assert first["counts"] == second["counts"] == {"global_name": 2}
        assert (
            first["next_global_start"] == second["next_global_start"] == hex(base + 8)
        )
        assert first["functions_scanned"] == 0 and first["data_items_scanned"] == 2
        for result, ea in [(first, base), (second, base + 4)]:
            (row,) = result["findings"]
            assert row["function"] is None and row["global_ea"] == row["ea"] == hex(ea)
            assert row["status"] == "defect"
        changed = c.call(
            "rename",
            batch={
                "data": [
                    {"old": hex(base), "new": "sample_limit"},
                    {"old": hex(base + 4), "new": "completed_total"},
                    {"old": "0x3fc", "new": "sample_counter"},
                ]
            },
        )
        assert all(row["ok"] for row in changed["data"]), changed
        function = c.exports["fetch"]
        function_name = c.python(f"import idc\nprint(idc.get_name({function}))")
        for target in (function, function_name):
            rejected = c.call("rename", batch={"data": {"old": target, "new": "wrong_global"}})
            assert not rejected["data"][0]["ok"]
        before = c.python(f"import idc\nprint(idc.get_type({base}), idc.get_type({base + 4}))")
        mismatched, stale, code_target = c.call(
            "set_type",
            edits=[
                {"kind": "global", "addr": hex(base), "name": "completed_total", "ty": "short"},
                {"kind": "global", "addr": hex(base), "name": "previous_sample_limit", "ty": "short"},
                {"kind": "global", "addr": function, "ty": "short"},
            ],
        )
        assert "error" in mismatched and "error" in code_target
        assert not stale.get("ok") and "previous_sample_limit" in stale["error"], stale
        assert c.python(f"import idc\nprint(idc.get_type({base}), idc.get_type({base + 4}))") == before
        assert c.python(f"import idc\nprint(idc.get_name({function}))") == function_name
        (typed,) = c.call(
            "set_type",
            edits={"kind": "global", "addr": "0x3fc", "name": "sample_counter", "ty": "volatile int"},
        )
        assert typed["ok"] and typed["addr"] == "0x3fc" and typed["name"] == "sample_counter"

        def verify_names(client):
            assert not client.scan(
                kinds=["global_name", "absolute_memory"], addrs=client.exports["fetch"]
            )["findings"]
            assert "sample_counter" in client.code("fetch")
            assert "sample_limit" in client.code("fetch_limit")
            assert not client.scan(
                kinds="absolute_memory", addrs=client.exports["fetch_limit"]
            )["findings"]
            assert globals_in_db(client) == all_globals - {
                hex(base),
                hex(base + 4),
                "0x3fc",
            }
            assert client.call("decomp_scan", **args)["findings"] == []
            result = client.python(
                f"import ida_name\nprint([ida_name.get_ea_name(x) for x in ({base}, {base + 4}, 0x3fc)])"
            )
            assert ast.literal_eval(result) == [
                "sample_limit",
                "completed_total",
                "sample_counter",
            ]

        verify_names(c)
        save_and_verify(c, saved)
    with live_session(saved) as c:
        verify_names(c)


def test_scan_argument_errors_explain_how_to_correct_request(build):
    with live_session(build("decomp_evidence")) as c:
        for arguments, message in [
            ({"count": 101}, "count 1..100"),
            ({"limit": 501}, "limit 1..500"),
            ({"kinds": []}, "Choose at least one kind"),
            ({"kinds": "unknown"}, "Unknown kind"),
            ({"kinds": "globals", "offset": 1}, "Use global_start"),
            ({"kinds": "names", "global_start": "0x1000"}, "global_start requires"),
            ({"kinds": "names", "code_start": "0x1000"}, "code_start requires"),
            ({"kinds": "unowned_code", "offset": 1}, "resume with code_start"),
            ({"kinds": ["unowned_code", "globals"]}, "Use unowned_code alone"),
            ({"kinds": "unowned_code", "addrs": "0x1000"}, "Use unowned_code alone"),
        ]:
            with pytest.raises(AssertionError, match=message):
                c.call("decomp_scan", **arguments)


def test_global_scan_finds_undefined_data_reference_once_across_pages(build):
    with live_session(build("decomp_evidence")) as c:
        c.python("""import ida_segment, ida_bytes, ida_xref, ida_name
assert ida_segment.add_segm(0,0x31000000,0x31000100,"refs","DATA")
for src in (0x31000000,0x31000004):
    assert ida_bytes.create_dword(src,4)
    assert ida_name.set_name(src,"ref_%x" % src)
    assert ida_xref.add_dref(src,0x31000020,ida_xref.dr_O | ida_xref.XREF_USER)
assert ida_bytes.is_unknown(ida_bytes.get_flags(0x31000020))
""")
        page = c.call("decomp_scan", kinds="globals", global_start="0x31000000", count=1)
        row, = page["findings"]
        assert row["global_ea"] == "0x31000020" and row["related_addrs"] == ["0x31000000"]
        assert not c.call("decomp_scan", kinds="globals", global_start=page["next_global_start"], count=1)["findings"]


def test_unnamed_globals_respects_named_array_across_item_heads(build):
    src = build("decomp_evidence")
    with live_session(src) as c:
        base = 0x2ffffff8
        c.python(f"""import ida_bytes, ida_nalt, ida_name, ida_segment, ida_typeinf as t
base = {base}
assert ida_segment.add_segm(0, base, base + 32, "array_items", "DATA")
for p in range(base, base + 20, 4):
    assert ida_bytes.create_dword(p, 4)
assert ida_name.set_name(base, "sample_counts")
a = t.tinfo_t()
assert t.parse_decl(a, None, "const unsigned counts[3];", t.PT_SIL)
ida_nalt.set_tinfo(base, a)
ida_nalt.set_userti(base)
assert ida_nalt.is_userti(base) and ida_bytes.get_item_size(base) == 4
""")
        def value_at(offset):
            return c.call("get_global_value", queries=hex(base + offset))[0]["value"]

        c.python(f"import ida_bytes\nida_bytes.put_dword({base + 4}, 0x12345678);ida_bytes.put_dword({base + 8}, 0x76543210)")
        assert value_at(4) == "0x12345678"
        assert value_at(5) is None
        assert value_at(12) is None

        def found(start):
            return {row["global_ea"] for row in
                    c.scan(kinds="globals", global_start=hex(start))["findings"]}
        after = {hex(base + 12), hex(base + 16)}
        assert found(base) == after
        assert found(base + 8) == after
        assert not c.scan(kinds="global_name", addrs=c.exports["fetch_limit"])["findings"]
        # A separate named object bounds the evidence from the original declaration.
        c.python(f"import ida_name\nassert ida_name.set_name({base + 4}, 'separate_counter')")
        assert value_at(8) == "0x76543210"  # Independently referenced dword.
        assert hex(base + 8) in found(base + 8)
        c.python(f"import ida_name, ida_nalt\nassert ida_name.set_name({base + 4}, '')\nida_nalt.clr_userti({base})")
        assert hex(base + 8) in found(base + 8)

        def set_array(byte_count):
            c.python(f"""import ida_typeinf as t, ida_nalt
a = t.tinfo_t()
assert t.parse_decl(a, None, "unsigned char counts[{byte_count}];", t.PT_SIL)
ida_nalt.set_tinfo({base}, a)
ida_nalt.set_userti({base})
""")

        set_array(10)
        assert value_at(4) == "0x78" and value_at(8) == "0x76543210"
        assert hex(base + 4) not in found(base + 4)
        assert hex(base + 8) in found(base + 8)  # The dword straddles the end.
        set_array(40)
        assert value_at(4) is None
        assert hex(base + 4) in found(base + 4)  # The declaration crosses the segment.

        c.declare("struct ScanRecord { unsigned prefix; union { double amount; unsigned halves[2]; } value; };")
        c.python(f"""import ida_typeinf as t, ida_nalt
record = t.tinfo_t()
assert record.get_named_type(None, 'ScanRecord')
ida_nalt.set_tinfo({base}, record)
ida_nalt.set_userti({base})
""")
        assert hex(base + 8) not in found(base + 8)
        assert hex(base + 16) in found(base + 16)
        assert value_at(4) is None  # Padding before the 8-byte union.
        assert value_at(9) is None  # Interior of a union without a selected member.

        c.declare("struct FieldPair { unsigned char kind; unsigned char pad; unsigned short value; };")
        c.python(f"""import ida_typeinf as t, ida_nalt
a = t.tinfo_t()
assert t.parse_decl(a, None, "FieldPair pairs[3];", t.PT_SIL)
ida_nalt.set_tinfo({base}, a)
ida_nalt.set_userti({base})
""")
        assert value_at(6) == "0x1234"
        records = c.call("read_struct", queries=[{"addr": hex(base + off)} for off in (0, 4, 8, 6, 12)])
        assert [r["struct"] for r in records[:3]] == ["FieldPair"] * 3
        assert records[1]["members"][2]["value"] == "0x1234 (4660)"
        assert all(r["members"] is None and r["error"] for r in records[3:])


def test_x87_register_argument_tracks_stack_slots(build):
    with live_session(build("decomp_x87_stack")) as c:
        c.types(
            x87_scale_input="double __usercall f@<st0>(double value@<st0>, int unused@<edx>)",
            x87_replace_input="double __usercall f@<st0>(double value@<st0>)",
            x87_replace_after_pop="double __usercall f@<st0>(double value@<st2>)",
            x87_copy_input="double __usercall f@<st0>(double value@<st1>)",
            x87_replace_after_compare="double __usercall f@<st0>(double value@<st3>)",
            x87_rotate_stack="double __usercall f@<st0>(double value@<st1>, int unused@<edx>)",
        )
        assert not c.scan(kinds="register_argument", addrs=c.exports["x87_copy_input"])["findings"]
        for name, argument, register, instruction in (
            ("x87_scale_input", "unused", "edx", "xor"),
            ("x87_replace_input", "value", "st0", "fst"),
            ("x87_replace_after_pop", "value", "st2", "fst"),
            ("x87_replace_after_compare", "value", "st3", "fst"),
            ("x87_rotate_stack", "unused", "edx", "xor"),
        ):
            (row,) = c.scan(kinds="register_argument", addrs=c.exports[name])["findings"]
            assert f"Incoming {argument} in {register}" in row["evidence"]
            assert f"overwritten by {instruction} before any read" in row["evidence"]

        c.types(x87_scale_input="double __usercall f@<st0>(double value@<st0>, __unused int scratch@<edx>)")
        assert not c.scan(kinds="register_argument", addrs=c.exports["x87_scale_input"])["findings"]


def test_architectural_status_and_simd_mask_results(build):
    with live_session(build("decomp_x87_stack")) as c:
        c.types(
            read_x87_status="unsigned __cdecl f(void)",
            vector_sign_mask="unsigned __cdecl f(const void *source)",
        )
        status = c.scan(kinds="uninitialized_local", addrs=c.exports["read_x87_status"])
        assert not status["findings"], status
        mask = c.scan(kinds="uninitialized_local", addrs=c.exports["vector_sign_mask"])
        (row,) = mask["findings"]
        ecx_names = c.python(f"""import ida_hexrays as h
cf = h.decompile({c.exports["vector_sign_mask"]}, None, h.DECOMP_NO_CACHE)
cf.get_pseudocode()
print([v.name for v in cf.get_lvars() if v.is_reg_var() and h.get_mreg_name(v.get_reg1(), v.width) == 'ecx'])
""")
        assert row["subject"] in ast.literal_eval(ecx_names), row


def test_restore_abi_data_and_bounds(build, tmp_path):
    src = build("decomp_evidence")
    saved = tmp_path / "restored.i64"
    with live_session(src) as c:
        c.python("""import ida_segment, ida_bytes, ida_name
assert ida_segment.add_segm(0, 0x30000000, 0x30000100, "limits", "DATA")
assert ida_bytes.create_dword(0x30000000, 4)
assert ida_name.set_name(0x30000000, "sample_limit")
""")
        c.declare("struct Pair { int field_0; int denominator; };")
        c.types(
            consume="int __cdecl f(Pair *value)",
            forwarded="int __cdecl f(void *opaque)",
            single_field="int __cdecl f(int opaque)",
            get_pair="void *__cdecl f(void)",
            pop_two="int __stdcall f(int first)",
            plus_reg="int __cdecl f(void)",
            cpu_features="unsigned int __cdecl f(void)",
            halves="unsigned __int64 __cdecl f(unsigned low, unsigned high)",
            narrow_result="unsigned int __cdecl f(unsigned char value)",
            do_x87="void __noreturn f(void)",
        )
        # Prime the listing before changing the global to catch stale dependency caches.
        c.code("read_word")
        c.edit(
            "set_type",
            edits={"kind": "global", "addr": "storage", "ty": "unsigned char[32]"},
        )
        assert "&storage[" in c.code("read_word")
        c.verify_findings(RECOVERY_CASES["abi"])
        undefined = c.scan(kinds="uninitialized_local", addrs=c.exports["plus_reg"])["findings"]
        assert len(undefined) == 2, [(row["ea"], row["evidence"]) for row in undefined]
        assert len({row["subject"] for row in undefined}) == 2
        assert len({row["ea"] for row in undefined}) == 1
        assert all("possibly undefined" in row["evidence"] and "no ctree definition" in row["evidence"]
                   for row in undefined)
        cpu = c.exports["cpu_features"]
        assert c.scan(kinds="inline_assembly", addrs=cpu)["findings"]
        assert not c.scan(kinds="uninitialized_local", addrs=cpu)["findings"]
        findings = c.scan(kinds="call_signature")["findings"]
        assert any(
            "RET pops 8" in row["evidence"] and row["status"] == "defect"
            for row in findings
        )
        c.declare("struct CountAndLabel { unsigned count; const char *label; };")
        c.types(
            forwarded="int __cdecl f(CountAndLabel *value)",
            get_pair="void *__usercall f@<eax>(int fake@<eax>)",
        )
        c.verify_findings(
            RECOVERY_CASES["conflicting_types"],
            kinds=["type_conflict", "register_argument"],
        )

        # Move the branch target into the middle of a separate function.
        ea = int(c.exports["branch"], 16)
        c.python(
            f"import ida_funcs as f, ida_problems as p\nassert f.set_func_end({ea},{ea + 9})\nassert f.add_func({ea + 9},{ea + 12})\np.remember_problem(p.PR_ILLADDR,{ea},'test operand')"
        )
        c.verify_findings(RECOVERY_CASES["boundaries"], addrs=c.exports["branch"])
        label = c.python("import ida_problems as p; print(p.get_problem_name(p.PR_ILLADDR))")
        problems = c.scan(addrs=c.exports["branch"], kinds="ida_problem")["findings"]
        assert any(row["evidence"] == f"{label}: test operand" for row in problems)
        c.python(
            f"import ida_problems as p\np.forget_problem(p.PR_ILLADDR, {ea})\n"
            f"p.remember_problem(p.PR_ILLADDR, {ea})"
        )
        problems = c.scan(addrs=c.exports["branch"], kinds="ida_problem")["findings"]
        assert any(row["evidence"] == label for row in problems)
        for name in ("get_word_12_sample", "Handler_02", "get_byte_count", "do_x87"):
            result = c.call(
                "rename", batch={"func": {"addr": c.exports["do_x87"], "name": name}}
            )
            assert result["func"][0]["ok"]
            assert bool(
                c.scan(addrs=c.exports["do_x87"], kinds="function_name")["findings"]
            ) == (name == "Handler_02" or name.startswith("get_word_"))
        c.python(
            f"import ida_funcs as f, ida_problems as p, ida_auto\nf.del_func({ea + 9})\nf.del_func({ea})\nassert f.add_func({ea},{ea + 12})\np.forget_problem(p.PR_ILLADDR,{ea})\nida_auto.plan_and_wait({ea},{ea + 12})"
        )
        c.declare("struct Pair { int numerator; int denominator; };")
        c.types(
            consume="int __cdecl f(const Pair *value)",
            returned="int __cdecl f(void)",
            forwarded="int __cdecl f(const Pair *value)",
            single_field="int __cdecl f(const Pair *value)",
            get_pair="Pair *__cdecl f(void)",
            pop_two="int __stdcall f(int first, int second)",
            plus_reg="int __fastcall f(int first, int second)",
            reg_caller="int __cdecl f(int first)",
            field_array="int __cdecl f(const int *values, int index)",
            read_word="int __cdecl f(unsigned int index)",
            branch="int __cdecl f(int value)",
            fetch="int __cdecl f(void)",
            fetch_limit="int __cdecl f(void)",
            do_x87="void __cdecl f(void)",
            narrow_result="unsigned char __cdecl f(unsigned char value)",
        )
        c.edit(
            "set_type",
            edits=[
                {"kind": "global", "addr": "storage", "ty": "unsigned short[16]"},
                {"kind": "global", "addr": "data_pair", "ty": "Pair"},
                {"kind": "global", "addr": "sample_limit", "ty": "volatile int"},
            ],
        )

        def verify_abi(client):
            for name, fragments in {
                "consume": ("value->numerator / value->denominator",),
                "forwarded": ("consume(value)",),
                "single_field": ("value->denominator",),
                "returned": ("get_pair()", "consume(pair)"),
                "get_pair": ("return &data_pair",),
                "read_word": ("storage[index]",),
                "field_array": ("values[index + 8]",),
                "plus_reg": ("__fastcall", "second + first"),
                "pop_two": ("__stdcall", "int second"),
                "narrow_result": ("unsigned __int8", "return value"),
                "branch": ("value + 1", "return -1"),
                "reg_caller": ("plus_reg(first, 7)",),
            }.items():
                body = client.code(name)
                assert all(fragment in body for fragment in fragments), (name, body)
            client.python(f"""import ida_funcs as f, ida_problems as p
assert f.get_func({ea}).end_ea == {ea + 12} and p.get_problem(p.PR_ILLADDR,{ea}) != {ea}
assert not (f.get_func({client.exports["do_x87"]}).flags & f.FUNC_NORET)
""")
            final = client.scan()
            assert final["findings_total"] == 0, final["findings"]

        verify_abi(c)
        save_and_verify(c, saved)
    with live_session(saved) as c:
        verify_abi(c)


def test_x87_control_word_requires_a_matching_store_on_every_path(build):
    with live_session(build("decomp_x87_control")) as c:
        for name in ("control", "conditional", "other_slot", "full_dword"):
            addr = c.exports[name]
            exact = c.scan(addrs=addr, kinds="uninitialized_local")["findings"]
            assert len(exact) == 1 and "possibly undefined" in exact[0]["evidence"]
            default = c.scan(addrs=addr)["findings"]
            if name == "control":
                assert exact[0]["status"] == "remnant" and "control word stored at" in exact[0]["evidence"]
                assert all(row["rule"] != "uninitialized_local" for row in default)
            else:
                assert exact[0]["status"] == "review" and exact[0] in default


def test_strlen_terminator_requires_a_preserved_zero(build):
    with live_session(build("decomp_strlen_byte")) as c:
        c.types(trim="void __cdecl trim(char *name)",
                overwritten="void __cdecl overwritten(char *name, char replacement)",
                alternate_path="void __cdecl alternate_path(char *name, int alternate)")
        for name in ("trim", "overwritten", "alternate_path"):
            addr = c.exports[name]
            exact = c.scan(addrs=addr, kinds="uninitialized_local")["findings"]
            proven = [row for row in exact if "AL is zero on loop exit" in row["evidence"]]
            if name == "trim":
                assert len(proven) == 1 and proven[0]["status"] == "remnant", (exact, c.code(name))
                assert proven[0] not in c.scan(addrs=addr)["findings"]
            else:
                assert not proven


def test_register_storage_slice_and_integer_address(build):
    with live_session(build("decomp_register_slice")) as c:
        c.types(rounded="__int64 __cdecl f(float input)",
                from_address="unsigned __fastcall f(unsigned address)")
        rounded = c.exports["rounded"]
        assert "*((float *)&result + 1)" in c.code("rounded")
        assert c.scan(kinds="raw_fields", addrs=rounded)["findings"] == []
        partial = c.scan(kinds="partial_value", addrs=rounded)["findings"]
        assert any(row["status"] == "remnant" and "byte offset 4" in row["evidence"]
                   and row["subject"] == "result" for row in partial)
        fields = c.scan(kinds="raw_fields", addrs=c.exports["from_address"])["findings"]
        assert len(fields) == 1 and fields[0]["subject"] == "address"
        assert "offsets [2], access widths [1]" in fields[0]["evidence"]


def test_restore_decompiler_failure_and_explain_codegen(build, tmp_path):
    src = build("decomp_codegen")
    saved = tmp_path / "restored.i64"
    with live_session(src) as c:
        c.types(
            long_body="int __cdecl f(void)",
            from_words="double __cdecl f(unsigned low, unsigned high)",
            mixed_halves="unsigned __int64 __cdecl f(unsigned low, unsigned high)",
            inspect_bcd="void __cdecl f(long double *source)",
            inspect_segment="void __cdecl f(void)",
        )
        ea = c.exports["long_body"]
        frame = f"""import ida_frame, ida_funcs, ida_hexrays as h
g = ida_funcs.get_func({ea})
"""
        original = int(c.python(frame + "print(g.frsize)"))

        def set_frame(size):
            c.python(
                frame
                + f"assert ida_frame.set_frame_size(g, {size}, g.frregs, g.argsize)\nh.mark_cfunc_dirty({ea})"
            )

        set_frame(0x200000)
        assert not c.scan(kinds="function_prototype", addrs=ea)["findings"]
        c.python(f"import ida_problems as p\np.remember_problem(p.PR_ILLADDR, {ea}, 'test operand')")
        for kinds in ("ida_problem", "function_prototype,ida_problem"):
            rows = c.scan(kinds=kinds, addrs=ea)["findings"]
            assert any(row["rule"] == "ida_problem" and "test operand" in row["evidence"] for row in rows)
        mixed = c.call("decomp_scan", addrs=ea, kinds="ida_problem,warning")
        assert mixed["errors"] and mixed["counts"]["ida_problem"] >= 1
        c.python(f"import ida_problems as p\np.forget_problem(p.PR_ILLADDR, {ea})")
        bad = c.call("decomp_scan", addrs=ea, kinds="decompile_failed")
        assert len(bad["errors"]) == 1 and bad["counts"] == {
            RECOVERY_CASES["failure"]["long_body"]: 1
        }
        assert (
            bad["findings"][0]["function"] == ea
            and bad["findings"][0]["status"] == "defect"
        )
        assert "stack frame is too big" in bad["findings"][0]["evidence"].lower()
        set_frame(original)
        c.verify_findings(RECOVERY_CASES["codegen"])
        assert c.scan()["findings"] == [] and "return 0" in c.code("long_body")
        save_and_verify(c, saved)
    with live_session(saved) as c:
        assert c.scan()["findings"] == [] and "COERCE_DOUBLE" in c.code("from_words")
        assert int(c.python(frame + "print(g.frsize)")) == original
        assert "return 0" in c.code("long_body")
        traces = c.scan(include_remnants=True)["findings"]
        assert all(row["status"] == "remnant" for row in traces)
        assert {(row["function"], row["rule"]) for row in traces} == {
            (c.exports[name], rule)
            for name, rule in (
                ("inspect_bcd", "inline_assembly"),
                ("inspect_segment", "inline_assembly"),
                ("mixed_halves", "partial_value"),
                ("from_words", "bit_coercion"),
            )
        }


@pytest.mark.parametrize("optimization", ["/O1", "/O2"])
def test_restore_record_above_4gb(build, tmp_path, optimization):
    src = build("decomp_record64", "x64", optimization)
    saved = tmp_path / "restored.i64"
    with live_session(src) as c:
        assert int(c.exports["weight"], 16) > 0xFFFFFFFF
        c.verify_findings(
            {"weight": "raw_fields argument_name", "transform": "untyped_constant"}
        )
        c.declare(
            "struct Event { unsigned short kind, group; unsigned count; const void *owner; unsigned __int64 serial; };",
            "enum Operation { Increment, Multiply, Shift, SetBits, Divide, Invert, AddQuarter, Modulo, ShiftByte, Toggle, Square, Divide13 };",
        )
        c.types(
            weight="unsigned __int64 f(const Event *event)",
            transform="unsigned f(Operation operation, unsigned value)",
            read_histogram="unsigned f(const unsigned *histogram, unsigned index)",
        )
        body = c.code("transform")
        # /O1 lowers the switch into two chains of single-assignment differences.
        # Name each temporary from its verified RHS in this fixture.
        names = {"value": "fallback_value"}
        offsets = {"operation": 0}
        edits = []
        for local, source, step in re.findall(
            r"^\s*(v\d+) = (\w+)(?: - (\d+))?;", body, re.M
        ):
            if step and source in offsets:
                offsets[local] = offsets[source] + int(step)
                new = f"distance_from_case_{offsets[local]}"
            elif source in names and not step:
                new = names[source]
            else:
                continue
            edits.append(
                {"func_addr": c.exports["transform"], "old": local, "new": new}
            )
        if edits:
            assert all(
                row["ok"] for row in c.call("rename", batch={"local": edits})["local"]
            )
        assert c.scan()["findings"] == []
        assert all(
            field in c.code("weight") for field in ("->group", "->count", "->serial")
        )
        assert (
            "case Divide:" if optimization == "/O2" else "distance_from_case_7"
        ) in c.code("transform")
        save_and_verify(c, saved)
    with live_session(saved) as c:
        assert c.scan()["findings"] == [] and "histogram[index]" in c.code(
            "read_histogram"
        )


@pytest.mark.parametrize("architecture", ["x86", "x64"])
@pytest.mark.parametrize("optimization", ["/O1", "/O2"])
def test_restore_callback_prototypes(build, tmp_path, architecture, optimization):
    src = build(
        "decomp_callbacks", architecture, optimization, native_entry="check_fixture"
    )
    saved = tmp_path / "callbacks.i64"
    cb_cc = "__stdcall" if architecture == "x86" else "__fastcall"
    impl = f"int {cb_cc} f(const Job *job, int value)"
    typed_arg = "int __cdecl f(Callback cb, const Job *job, int value)"
    opaque_arg = typed_arg.replace("Callback cb", "void *cb")
    signatures = dict(
        accumulate=impl,
        subtract=impl,
        via_argument=opaque_arg,
        pass_argument=opaque_arg,
        via_global="int __cdecl f(const Job *job, int value)",
        via_member="int __cdecl f(const Hooks *hooks, const Job *job, int value)",
        via_local="int __cdecl f(unsigned choose, const Job *job, int value)",
        via_array="int __cdecl f(void *const *slots, unsigned index, const Job *job, int value)",
        wire_default="void __cdecl f(Hooks *hooks)",
        choose_callback="void *__cdecl f(unsigned choose)",
        compare_callback="int __cdecl f(const Hooks *hooks, unsigned choose)",
        via_factory="int __cdecl f(unsigned choose, const Job *job, int value)",
        ordinary_scalar="int __cdecl f(int n)",
        direct_call="int __cdecl f(const Job *job, int value)",
        read_tag="int __cdecl f(const Hooks *hooks)",
    )

    def subjects(c, name):
        rows = c.scan(addrs=c.exports[name], kinds="callback_prototype")["findings"]
        assert all(r["status"] == "review" for r in rows)
        return {r["subject"] for r in rows}

    with live_session(src) as c:
        entries = [c.exports[name] for name in signatures]
        c.verify_findings(RECOVERY_CASES["callbacks"], addrs=c.exports["via_argument"])
        for _ in range(2):
            rows = c.scan(addrs=entries, kinds="function_prototype")["findings"]
            assert {r["function"] for r in rows} == set(entries)
        c.declare(
            "struct Job { int base; };",
            f"typedef int ({cb_cc} *Callback)(const Job *job, int value);",
            "struct Hooks { unsigned tag; void *run; };",
        )

        def set_hook_type(previous, current):
            c.edit(
                "set_type",
                edits={
                    "kind": "field",
                    "struct": "Hooks",
                    "field": "run",
                    "expected_type": previous,
                    "ty": current,
                },
            )

        c.types(**signatures)
        c.edit(
            "set_type",
            edits={
                "kind": "global",
                "addr": c.exports["active_callback"],
                "ty": "void *volatile",
            },
        )
        assert c.scan(addrs=entries, kinds="function_prototype")["findings"] == []
        for name, subject in (
            ("via_argument", "argument cb"),
            ("via_global", "global active_callback"),
            ("via_member", "field Hooks.run"),
            ("wire_default", "field Hooks.run"),
            ("via_factory", "return of choose_callback"),
        ):
            assert subject in subjects(c, name), (name, subjects(c, name), c.code(name))
        assert any(s.startswith("slot ") for s in subjects(c, "via_array"))
        assert any(subject.startswith("local ") for subject in subjects(c, "via_local"))
        for control in ("ordinary_scalar", "direct_call", "read_tag"):
            assert subjects(c, control) == set()

        c.types(
            via_array="int __cdecl f(const Callback *slots, unsigned index, const Job *job, int value)"
        )
        assert not subjects(c, "via_array")
        c.types(via_argument=typed_arg)
        assert not subjects(c, "via_argument")
        assert "argument cb" in subjects(c, "pass_argument")
        c.types(
            pass_argument=typed_arg,
            choose_callback="Callback __cdecl f(unsigned choose)",
        )
        c.edit(
            "set_type",
            edits={
                "kind": "global",
                "addr": c.exports["active_callback"],
                "ty": "Callback volatile",
            },
        )
        set_hook_type("void *", "Callback")
        c.types(choose_callback="void *__cdecl f(unsigned choose)")
        assert not subjects(c, "compare_callback"), c.code("compare_callback")
        assert "return of choose_callback" in subjects(c, "via_factory")
        c.types(choose_callback="Callback __cdecl f(unsigned choose)")
        c.declare("struct SourceHooks { unsigned tag; void *run; };")
        c.types(
            wire_argument="void __cdecl f(Hooks *hooks, void *cb)",
            wire_member="void __cdecl f(Hooks *hooks, const SourceHooks *source)",
            wire_factory="void __cdecl f(Hooks *hooks, unsigned choose)",
        )
        assert subjects(c, "wire_argument") == {"argument cb"}
        assert subjects(c, "wire_member") == {"field SourceHooks.run"}
        # Registration has two independent declarations, including on x64 where an indirect
        # call alone often leaves the argument and return widths ambiguous.
        c.declare(f"typedef int ({cb_cc} *QualifiedCallback)(const Job *const job, volatile int value);")
        c.types(wire_argument="void __cdecl f(Hooks *hooks, QualifiedCallback cb)")
        assert not subjects(c, "wire_argument")
        qualifier_decl = c.python("""
import ida_typeinf as t
v=t.tinfo_t(); assert v.get_named_type("QualifiedCallback")
f=v.get_pointed_object()
print((f.get_nth_arg(0).is_const(), f.get_nth_arg(0).get_pointed_object().is_const(), f.get_nth_arg(1).is_volatile()))
""")
        assert qualifier_decl == "(True, True, True)"
        invalid_signatures = [
            f"int ({cb_cc} *BadPointee)(Job *, int)",
            f"int ({cb_cc} *BadArity)(const Job *)",
            f"__int64 ({cb_cc} *BadReturn)(const Job *, int)",
        ]
        if architecture == "x86":
            invalid_signatures.append("int (__cdecl *BadConvention)(const Job *, int)")
        source_type = "void *"
        for declaration in invalid_signatures:
            bad_type = re.search(r"\*(Bad\w+)\)", declaration)[1]
            c.declare("typedef " + declaration + ";")
            c.types(wire_argument=f"void __cdecl f(Hooks *hooks, {bad_type} cb)")
            (assigned,) = c.scan(
                addrs=c.exports["wire_argument"], kinds="callback_prototype"
            )["findings"]
            assert assigned["subject"] == "field Hooks.run"
            assert "Assigned argument cb has type" in assigned["evidence"]
            c.types(choose_callback=f"{bad_type} __cdecl f(unsigned choose)")
            (returned,) = c.scan(
                addrs=c.exports["wire_factory"], kinds="callback_prototype"
            )["findings"]
            assert "Assigned return of choose_callback" in returned["evidence"]
            c.edit(
                "set_type", edits={"kind": "field", "struct": "SourceHooks",
                                   "field": "run", "expected_type": source_type, "ty": bad_type},
            )
            source_type = bad_type
            (copied,) = c.scan(
                addrs=c.exports["wire_member"], kinds="callback_prototype"
            )["findings"]
            assert "Assigned field SourceHooks.run" in copied["evidence"]
            set_hook_type("Callback", bad_type)
            c.types(pass_argument=typed_arg.replace("Callback cb", f"{bad_type} cb"))
            for name, subject, evidence in (
                ("wire_default", "field Hooks.run", "Assigned function"),
                ("pass_argument", "argument cb", "callback use requires"),
            ):
                mismatch = c.scan(addrs=c.exports[name], kinds="callback_prototype")[
                    "findings"
                ]
                assert any(
                    row["subject"] == subject
                    and evidence in row["evidence"]
                    for row in mismatch
                ), mismatch
            set_hook_type(bad_type, "Callback")
            c.types(pass_argument=typed_arg)
            assert not subjects(c, "wire_default") and not subjects(c, "pass_argument")
        c.types(
            wire_argument="void __cdecl f(Hooks *hooks, Callback cb)",
            wire_member="void __cdecl f(Hooks *hooks, const Hooks *source)",
        )
        assert not subjects(c, "wire_argument") and not subjects(c, "wire_member")
        # A Windows procedure lookup returns an opaque address in a FARPROC.
        c.types(choose_callback="FARPROC __cdecl f(unsigned choose)")
        assert not subjects(c, "wire_factory")
        c.types(choose_callback="Callback __cdecl f(unsigned choose)")
        assert not subjects(c, "wire_factory")
        for name, new_name in (
            ("via_local", "selected"),
            ("choose_callback", "result"),
            ("via_factory", "chosen_callback"),
            ("via_global", "current_callback"),
        ):
            ea = c.exports[name]
            found = subjects(c, name)
            (row,) = [
                v
                for v in c.call("list_locals", addr=ea)["locals"]
                if not v["argument"] and "local " + v["name"] in found
            ]
            c.edit(
                "set_type",
                edits={
                    "kind": "local",
                    "addr": ea,
                    "local_id": row["local_id"],
                    "ty": "Callback",
                },
            )
            if row["name"] != new_name:
                changed = c.call(
                    "rename",
                    batch={
                        "local": {"func_addr": ea, "old": row["name"], "new": new_name}
                    },
                )
                assert changed["local"][0]["ok"], changed
        if architecture == "x64":
            for name in (
                "via_argument",
                "via_local",
                "via_factory",
                "via_member",
                "via_array",
            ):
                sites = c.python(f"import idautils, idc, ida_ua\n"
                                 f"print([hex(ea) for ea in idautils.FuncItems({c.exports[name]}) "
                                 "if idc.print_insn_mnem(ea) == 'call' and "
                                 "idc.get_operand_type(ea, 0) not in (ida_ua.o_near, ida_ua.o_far)])")
                assert ast.literal_eval(sites)
                c.edit("set_type", edits=[{"kind": "callsite", "addr": ea, "ty": "Callback"}
                                          for ea in ast.literal_eval(sites)])
        verify_callbacks(c, entries, architecture)
        set_hook_type("Callback", "void *")
        assert "field Hooks.run" in subjects(c, "via_member")
        assert not subjects(c, "via_argument")
        set_hook_type("void *", "Callback")
        save_and_verify(c, saved)
    with live_session(saved) as c:
        verify_callbacks(c, entries, architecture)


@pytest.mark.parametrize("architecture", ["x86", "x64"])
def test_callback_factory_return_uses_callsite_type(build, architecture):
    src = build("decomp_callbacks", architecture, "/O2", native_entry="check_fixture")
    with live_session(src) as c:
        c.declare("struct Job { int base; };",
                  "typedef int (__stdcall *Callback)(const Job *job, int value);",
                  "typedef Callback (__cdecl *Factory)(unsigned choose);")
        c.types(choose_callback="void *__cdecl f(unsigned choose)",
                via_factory="int __cdecl f(unsigned choose, const Job *job, int value)")
        ea = c.exports["via_factory"]
        target = c.exports["choose_callback"]
        subject = "return of choose_callback"
        def found():
            return {row['subject'] for row in c.scan(addrs=ea, kinds='callback_prototype')['findings']}

        assert subject in found()
        sites = c.python(f"import idautils\nprint([hex(a) for a in idautils.FuncItems({ea}) "
                         f"if {target} in idautils.CodeRefsFrom(a, False)])")
        (site,) = ast.literal_eval(sites)
        c.edit("set_type", edits={"kind": "callsite", "addr": site, "ty": "Factory"})
        assert subject not in found()


@pytest.mark.parametrize("architecture", ["x86", "x64"])
@pytest.mark.parametrize("function_operand", [False, True])
def test_forwarded_callback_uses_explicit_call_operand(build, architecture, function_operand):
    src = build("decomp_callbacks", architecture, "/O2", native_entry="check_fixture")
    with live_session(src) as c:
        ea = c.exports["forward_callback"]
        c.declare("struct Job { int base; };",
                  "typedef int (__stdcall *Callback)(const Job *job, int value);",
                  "typedef void (__cdecl *OtherCallback)(void);",
                  "typedef int (__cdecl *Invoker)(Callback, const Job *, int);")
        signature = "int __cdecl f(void *invoke, OtherCallback cb, const Job *job, int value)"
        c.types(forward_callback=signature)
        sites = c.python(f"import idautils, idc, ida_ua\n"
                         f"print([hex(a) for a in idautils.FuncItems({ea}) "
                         "if idc.print_insn_mnem(a) == 'call' and "
                         "idc.get_operand_type(a, 0) not in (ida_ua.o_near, ida_ua.o_far)])")
        (site,) = ast.literal_eval(sites)
        c.edit("set_type", edits={"kind": "callsite", "addr": site, "ty": "Invoker"})

        if function_operand:
            c.python(f"""import ida_typeinf as t, ida_nalt, ida_hexrays
pointer = t.tinfo_t()
assert ida_nalt.get_op_tinfo(pointer, {site}, 0) and pointer.is_funcptr()
assert ida_nalt.set_op_tinfo({site}, 0, pointer.get_pointed_object())
stored = t.tinfo_t()
assert ida_nalt.get_op_tinfo(stored, {site}, 0) and stored.is_func()
ida_hexrays.mark_cfunc_dirty({ea})""")

        def findings():
            return c.scan(addrs=ea, kinds="callback_prototype")["findings"]

        assert any(row["subject"] == "argument cb" and "callback use requires" in row["evidence"]
                   for row in findings())
        c.types(forward_callback=signature.replace("OtherCallback cb", "Callback cb"))
        assert {row["subject"] for row in findings()} == {"argument invoke"}


@pytest.mark.parametrize("architecture", ["x86", "x64"])
def test_callback_slot_at_byte_offset(build, architecture):
    src = build("decomp_callbacks", architecture, "/O2", native_entry="check_fixture")
    with live_session(src) as c:
        ea = c.exports["via_byte_offset"]
        c.declare("struct Job { int base; };",
                  "typedef int (__stdcall *Callback)(const Job *job, int value);")
        signature = "int __cdecl f(void **slots, unsigned offset, const Job *job, int value)"
        c.types(via_byte_offset=signature)
        site = c.python(f"import idautils, idc\nprint(hex(next(a for a in idautils.FuncItems({ea}) "
                        "if idc.print_insn_mnem(a) == 'call')))")
        c.edit("set_type", edits={"kind": "callsite", "addr": site, "ty": "Callback"})
        assert c.scan(addrs=ea, kinds="callback_prototype")["findings"]
        c.types(via_byte_offset=signature.replace("void **slots", "const Callback *slots"))
        assert not c.scan(addrs=ea, kinds="callback_prototype")["findings"]


def verify_callbacks(c, entries, architecture):
    for name, fragment in (
        ("via_argument", "cb(job, value)"),
        ("via_global", "current_callback = active_callback"),
        ("via_global", "current_callback(job, value)"),
        ("via_member", "hooks->run(job, value)"),
        ("via_array", "slots["),
        ("via_local", "selected(job, value)"),
        ("via_factory", "chosen_callback(job, value)"),
        ("pass_argument", "via_argument(cb, job, value)"),
        ("wire_default", "hooks->run = accumulate"),
    ):
        assert fragment in c.code(name), (name, c.code(name))
    # Read the saved declarations directly from IDA, independently of the scanner.
    c.python(f"""import ida_typeinf as t, ida_nalt as n, ida_hexrays as h
def at(ea):
    ty = t.tinfo_t()
    assert n.is_userti(ea) and n.get_tinfo(ty, ea)
    return ty
def details(ty):
    d = t.func_type_data_t()
    assert ty.get_func_details(d)
    return d
def callback(ty):
    assert ty.is_funcptr(), str(ty)
    signature(ty.get_pointed_object())
def signature(ty):
    d = details(ty)
    assert d.get_explicit_cc() == t.CM_CC_{"STDCALL" if architecture == "x86" else "FASTCALL"}, str(ty)
    assert d.rettype.is_signed() and d.rettype.get_size() == 4 and len(d) == 2, str(ty)
    job = d[0].type.get_pointed_object()
    assert job.get_final_type_name() == 'Job' and job.is_const() and d[1].type.is_signed() and d[1].type.get_size() == 4, str(ty)
for ea in {[int(ea, 16) for ea in entries]}:
    assert at(ea).is_func()
for ea in ({c.exports["accumulate"]}, {c.exports["subtract"]}):
    signature(at(ea))
for ea in ({c.exports["via_argument"]}, {c.exports["pass_argument"]}):
    fn = details(at(ea))
    callback(fn[0].type)
array_call = details(at({c.exports["via_array"]}))
callback(array_call[0].type.get_pointed_object())
factory = details(at({c.exports["choose_callback"]}))
callback(factory.rettype)
callback(at({c.exports["active_callback"]}))
hooks = t.tinfo_t()
assert hooks.get_named_type(None, 'Hooks')
_, member = hooks.get_udm('run')
callback(member.type)
for ea, name in (({c.exports["via_local"]}, 'selected'), ({c.exports["via_factory"]}, 'chosen_callback'), ({c.exports["via_global"]}, 'current_callback')):
    cf = h.decompile(ea)
    cf.get_pseudocode()
    local, = [v for v in cf.get_lvars() if v.name == name]
    assert local.has_user_type, name
    callback(local.type())
""")
    result = c.scan(addrs=entries)
    assert (
        result["functions_scanned"] == len(entries) and result["findings_total"] == 0
    ), result
