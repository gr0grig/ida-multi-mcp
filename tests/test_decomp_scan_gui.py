"""Opt-in live MCP recovery regression. IDA_GUI and MSVC_X86_BIN enable it.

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


def save_and_verify(c, path):
    result = c.call("idb_save", path=str(path))
    assert result["ok"] and path.is_file(), result


@pytest.mark.parametrize("architecture", ["x86", "x64"])
@pytest.mark.parametrize("optimization", ["/O1", "/O2"])
def test_restore_inheritance_and_nested_arrays(
    build, tmp_path, architecture, optimization
):
    src = build("decomp_inheritance.cpp", architecture, optimization)
    saved = tmp_path / "restored.i64"
    with gui(src) as c:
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
    with gui(saved) as c:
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
    with gui(src) as c:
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
            "struct Tagged { unsigned kind; Payload payload; };",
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
    with gui(saved) as c:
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
    with gui(src) as c:
        c.declare(
            flags.replace("delta:", "field_3:").replace("count:", "field_9:"),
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
        verify_packed_records(c, signatures)
        save_and_verify(c, saved)
    with gui(saved) as c:
        verify_packed_records(c, signatures)


def verify_packed_records(c, signatures):
    packet = int(c.exports["packet_data"], 16)
    queries = [
        {"addr": hex(packet)},
        {"addr": hex(packet + 1), "struct": "Flags"},
        {"addr": c.exports["wide_data"]},
        {"addr": c.exports["split_data"]},
        {"addr": c.exports["zero_data"]},
        {"addr": hex(packet + 9), "struct": "InnerWord"},
        {"addr": c.exports["sparse_data"], "struct": "OuterWord"},
        {"addr": c.exports["sparse_data"], "struct": "Flags"},
    ]
    results = c.call("read_struct", queries=queries)
    assert all(r.get("members") for r in results), results
    header, flags, wide, split, zero, inner, sparse, sparse_flags = [
        {m["name"]: m for m in r["members"]} for r in results
    ]
    assert {k: (int(m["offset"], 16), m["size"]) for k, m in header.items()} == {
        "version": (0, 1),
        "flags": (1, 4),
        "slots": (5, 8),
        "tail": (13, 2),
    }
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
            for t in c.server.server.registry.methods["tools/list"]()["tools"]
            if t["name"] == "decomp_scan"
        )
        jsonschema.validate(before, schema["outputSchema"])
        for name in ("get_dword_4_fixture", "raw_record"):
            result = c.call(
                "rename",
                batch={"func": {"addr": c.exports["raw_record"], "name": name}},
            )
            assert result["func"][0]["ok"]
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
        first = c.call("decomp_scan", count=1)
        assert (
            first["next_offset"] == 1
            and c.call("decomp_scan", offset=1, count=1)["next_offset"] == 2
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


def test_unnamed_database_globals(build, tmp_path):
    src = build("decomp_evidence")
    saved = tmp_path / "named-globals.i64"
    base = 0x30000000
    with gui(src) as c:
        assert not c.scan(kinds="names", addrs=c.exports["fetch"])["findings"]
        c.python(f"""import ida_segment, ida_bytes, ida_name, ida_nalt, idautils
ea = {base}
assert ida_segment.add_segm(0, ea, ea + 0x100, "test_globals", "DATA")
assert ida_bytes.create_dword(ea, 4)
assert ida_bytes.create_dword(ea+4, 4)
assert ida_bytes.create_dword(ea+8, 4)
assert ida_name.set_name(ea+8, "existing_total")
assert not ida_name.get_ea_name(ea) and not list(idautils.DataRefsTo(ea))
assert ida_segment.add_segm(0, 0x300, 0x400, "test_bss", "BSS")
assert ida_bytes.create_dword(0x3fc, 4)
ida_bytes.put_bytes(ea+16, b"example\\0")
assert ida_bytes.create_strlit(ea+16, 8, ida_nalt.STRTYPE_C)
""")
        scoped = c.scan(kinds="names", addrs=c.exports["fetch"])
        assert [
            f["global_ea"] for f in scoped["findings"] if f["rule"] == "global_name"
        ] == ["0x3fc"]
        # The default database pass reaches objects which have no ctree or xref.
        cursor = ""
        all_globals = set()
        while True:
            page = c.scan(kinds="globals", global_start=cursor, limit=500)
            all_globals.update(row["global_ea"] for row in page["findings"])
            cursor = page["next_global_start"]
            if cursor is None:
                break
        assert {hex(base), hex(base + 4), "0x3fc"} <= all_globals
        assert not ({hex(base + 8), hex(base + 16)} & all_globals)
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
                    {"old": hex(base), "new": "pending_total"},
                    {"old": hex(base + 4), "new": "completed_total"},
                    {"old": "0x3fc", "new": "sample_counter"},
                ]
            },
        )
        assert all(row["ok"] for row in changed["data"]), changed
        assert not c.scan(kinds="names", addrs=c.exports["fetch"])["findings"]
        assert c.call("decomp_scan", **args)["findings"] == []
        save_and_verify(c, saved)
    with gui(saved) as c:
        assert c.call("decomp_scan", **args)["findings"] == []


def test_restore_abi_data_and_bounds(build, tmp_path):
    src = build("decomp_evidence")
    saved = tmp_path / "restored.i64"
    with gui(src) as c:
        c.declare("struct Pair { int field_0; int denominator; };")
        c.types(
            consume="int __cdecl f(Pair *value)",
            forwarded="int __cdecl f(void *opaque)",
            single_field="int __cdecl f(int opaque)",
            get_pair="void *__cdecl f(void)",
            pop_two="int __stdcall f(int first)",
            plus_reg="int __cdecl f(void)",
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
        c.verify_findings(
            {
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
            }
        )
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
            {"forwarded": "type_conflict", "get_pair": "register_argument"},
            kinds=["type_conflict", "register_argument"],
        )

        # Move the branch target into the middle of a separate function.
        ea = int(c.exports["branch"], 16)
        c.python(
            f"import ida_funcs as f, ida_problems as p\nassert f.set_func_end({ea},{ea + 9})\nassert f.add_func({ea + 9},{ea + 12})\np.remember_problem(p.PR_ILLADDR,{ea},'test operand')"
        )
        c.verify_findings({"branch": "jumpout ida_problem"}, addrs=c.exports["branch"])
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
            do_x87="void __cdecl f(void)",
            narrow_result="unsigned char __cdecl f(unsigned char value)",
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


@pytest.mark.parametrize("optimization", ["/O1", "/O2"])
def test_restore_record_above_4gb(build, tmp_path, optimization):
    src = build("decomp_record64", "x64", optimization)
    saved = tmp_path / "restored.i64"
    with gui(src) as c:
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
    with gui(saved) as c:
        assert c.scan()["findings"] == [] and "histogram[index]" in c.code(
            "read_histogram"
        )
