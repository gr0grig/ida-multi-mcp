"""Opt-in live MCP recovery regression. IDA_GUI and MSVC_X86_BIN enable it.

Builds its own inputs and uses a private registry and fresh IDBs under tmp_path.
The SDK operations which seed bad metadata apply exclusively to these fixtures.
"""

import ast
from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import time

import pytest

from ida_multi_mcp.registry import InstanceRegistry
from ida_multi_mcp.server import IdaMultiMcpServer

FIXTURES = Path(__file__).parent / "fixtures"
pytestmark = pytest.mark.skipif(
    not os.environ.get("IDA_GUI") or not os.environ.get("MSVC_X86_BIN"),
    reason="requires an IDA GUI with the plugin and the x86 MSVC tools",
)


class Client:
    def __init__(self, instance):
        self.instance = instance
        self.server = IdaMultiMcpServer()
        self.exports = {}

    def call(self, name, **args):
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
        data = result["structuredContent"]
        assert "error" not in data, data
        return data

    def python(self, code):
        result = self.call("py_eval", code=code)
        assert not result["stderr"], result
        return result["stdout"].strip()

    def scan(self, **args):
        result = self.call("decomp_scan", count=100, **args)
        assert not result["errors"], result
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
        result = self.scan(include_remnants=True, **kwargs)
        for func, rules in expected.items():
            found = {
                f["rule"]
                for f in result["findings"]
                if f["function"] == self.exports[func]
            }
            assert set(rules.split()) <= found, (func, found, result)
        return result


@contextmanager
def gui(input_file):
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
        client = Client(instance)
        assert client.call("analysis_wait", timeout_sec=60)["finished"]
        exports = ast.literal_eval(
            client.python("import idautils\nprint(list(idautils.Entries()))")
        )
        client.exports = {
            name.lstrip("_").split("@")[0]: hex(ea) for _, _, ea, name in exports
        }
        yield client
    finally:
        if process.poll() is None:
            subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            f"(Get-Process -Id {process.pid}).CloseMainWindow() | Out-Null"],
                           timeout=10)
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.terminate()  # only this disposable test child
            process.wait(timeout=10)


@pytest.fixture
def build(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))

    def compile_sample(name):
        tools = Path(os.environ["MSVC_X86_BIN"])
        src = FIXTURES / (name + ".c")
        subprocess.run(
            [
                tools / "cl.exe",
                "/nologo",
                "/c",
                "/GS-",
                "/O1",
                "/Oy-",
                "/Fofixture.obj",
                src,
            ],
            cwd=tmp_path,
            check=True,
        )
        dst = tmp_path / (name + ".dll")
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
        return dst

    return compile_sample


def save_and_verify(c, path):
    result = c.call("idb_save", path=str(path))
    assert result["ok"] and path.is_file(), result


def test_restore_record_dispatch_and_names(build, tmp_path):
    src = build("decomp_scan")
    saved = tmp_path / "restored.i64"
    with gui(src) as c:
        before = c.verify_findings(
            {
                "raw_record": "raw_fields argument_name",
                "dispatch": "virtual_slot",
                "init_object": "method_table object_type global_name",
                "flags": "untyped_constant local_name partial_value",
                "byte_slice": "packed_bits",
                "read_global": "global_name warning",
                "array_sum": "pointer_stride",
            }
        )
        assert not any(
            f["rule"] == "raw_fields" and f["function"] == c.exports["array_sum"]
            for f in before["findings"]
        )
        page = c.scan(addrs=[c.exports["raw_record"], c.exports["flags"]], limit=1)
        next_page = c.scan(
            addrs=[c.exports["raw_record"], c.exports["flags"]],
            limit=1,
            finding_offset=page["next_finding_offset"],
        )
        assert (
            next_page["counts"] == page["counts"]
            and next_page["findings"] != page["findings"]
        )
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
        assert c.scan()["findings_total"] == 0
        assert "record->left" in c.code(
            "raw_record"
        ) and "self->methods->dec" in c.code("dispatch")
        save_and_verify(c, saved)
    with gui(saved) as c:
        assert c.scan()["findings_total"] == 0
        assert "record->delta" in c.code("raw_record")
        assert "SecondKind" in c.code("flags")
        assert c.scan(include_remnants=True)["counts"] == {
            "packed_bits": 1,
            "partial_value": 1,
        }


def test_restore_abi_data_and_bounds(build, tmp_path):
    src = build("decomp_evidence")
    saved = tmp_path / "restored.i64"
    with gui(src) as c:
        c.declare("struct Pair { int field_0; int denominator; };")
        c.types(
            consume="int __cdecl f(Pair *value)",
            forwarded="int __cdecl f(void *opaque)",
            get_pair="void *__cdecl f(void)",
            pop_two="int __stdcall f(int first)",
            plus_reg="int __cdecl f(void)",
            halves="unsigned __int64 __cdecl f(unsigned low, unsigned high)",
        )
        # Prime the listing before changing the global to catch stale dependency caches.
        c.code("read_word")
        c.edit(
            "set_type",
            edits={"kind": "global", "addr": "storage", "ty": "unsigned char[32]"},
        )
        assert "&storage[" in c.code("read_word")
        c.verify_findings(
            {
                "consume": "field_type",
                "fetch": "absolute_memory",
                "field_array": "pointer_stride",
                "forwarded": "argument_type",
                "returned": "return_cast",
                "read_word": "table_element",
                "plus_reg": "uninitialized_local",
                "pop_two": "call_signature",
            }
        )
        findings = c.scan(kinds="call_signature")["findings"]
        assert any(
            "RET pops 8" in row["evidence"] and row["status"] == "defect"
            for row in findings
        )

        # Move the branch target into the middle of a separate function.
        ea = int(c.exports["branch"], 16)
        c.python(
            f"import ida_funcs as f, ida_problems as p\nassert f.set_func_end({ea},{ea + 9})\nassert f.add_func({ea + 9},{ea + 12})\np.remember_problem(p.PR_ILLADDR,{ea},'test operand')"
        )
        c.verify_findings({"branch": "jumpout ida_problem"}, addrs=c.exports["branch"])
        for name in ("get_word_12_sample", "do_x87"):
            result = c.call("rename", batch={"func": {"addr":c.exports["do_x87"],"name":name}})
            assert result["func"][0]["ok"]
            assert bool(c.scan(addrs=c.exports["do_x87"], kinds="function_name")["findings"]) == name.startswith("get_word_")
        c.python(
            f"import ida_funcs as f, ida_problems as p, ida_auto\nf.del_func({ea + 9})\nf.del_func({ea})\nassert f.add_func({ea},{ea + 12})\np.forget_problem(p.PR_ILLADDR,{ea})\nida_auto.plan_and_wait({ea},{ea + 12})"
        )
        c.declare("struct Pair { int numerator; int denominator; };")
        c.types(
            consume="int __cdecl f(const Pair *value)",
            returned="int __cdecl f(void)",
            forwarded="int __cdecl f(const Pair *value)",
            get_pair="Pair *__cdecl f(void)",
            pop_two="int __stdcall f(int first, int second)",
            plus_reg="int __fastcall f(int first, int second)",
            reg_caller="int __cdecl f(int first)",
            field_array="int __cdecl f(const int *values, int index)",
            read_word="int __cdecl f(unsigned int index)",
            branch="int __cdecl f(int value)",
            fetch="int __cdecl f(void)",
            do_x87="void __cdecl f(void)",
        )
        c.edit(
            "set_type",
            edits=[
                {"kind": "global", "addr": "storage", "ty": "unsigned short[16]"},
                {"kind": "global", "addr": "data_pair", "ty": "Pair"},
            ],
        )
        assert "value->numerator" in c.code("consume")
        assert "storage[index]" in c.code("read_word")
        assert "first, 7" in c.code("reg_caller") and "value + 1" in c.code("branch")
        assert c.scan()["findings"] == []
        save_and_verify(c, saved)
    with gui(saved) as c:
        assert c.scan()["findings"] == []
        assert "value->numerator" in c.code("consume") and "first, 7" in c.code(
            "reg_caller"
        )


def test_restore_decompiler_failure_and_explain_codegen(build, tmp_path):
    src = build("decomp_codegen")
    saved = tmp_path / "restored.i64"
    with gui(src) as c:
        c.types(
            from_words="double __cdecl f(unsigned low, unsigned high)",
            mixed_halves="unsigned __int64 __cdecl f(unsigned low, unsigned high)",
            inspect_bcd="void __cdecl f(long double *source)",
            inspect_segment="void __cdecl f(void)",
        )
        c.python(
            'import ida_hexrays as h\nassert h.change_hexrays_config("MAX_FUNCSIZE = 1")'
        )
        bad = c.call(
            "decomp_scan", addrs=c.exports["long_body"], kinds="decompile_failed"
        )
        assert len(bad["errors"]) == 1 and bad["counts"] == {"decompile_failed": 1}
        assert "big" in bad["findings"][0]["evidence"].lower()
        c.python(
            'import ida_hexrays as h\nassert h.change_hexrays_config("MAX_FUNCSIZE = 64")'
        )
        c.verify_findings(
            {
                "from_words": "bit_coercion",
                "inspect_bcd": "inline_assembly",
                "inspect_segment": "inline_assembly",
                "mixed_halves": "partial_value",
            }
        )
        assert c.scan()["findings"] == [] and "return 0" in c.code("long_body")
        save_and_verify(c, saved)
    with gui(saved) as c:
        assert c.scan()["findings"] == [] and "COERCE_DOUBLE" in c.code("from_words")
