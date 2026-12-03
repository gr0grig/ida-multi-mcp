"""Compare TenDRA 4.1.2 RTTI and stored member pointers with its i386 runtime."""

import ast
import os
from pathlib import PurePosixPath

import pytest

from cpp_recovery_checks import check_recovery
from test_cpp_artifacts_gui import run
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify


@pytest.mark.skipif(not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI")
@pytest.mark.parametrize("stripped", [False, True])
def test_tendra_i386(stripped, tmp_path, monkeypatch):
    for key in ("CPP_WSL_TENDRA_MACHINE", "CPP_WSL_TENDRA_ENV", "CPP_WSL_QEMU_I386"):
        if not os.environ.get(key):
            pytest.skip("set " + key)
    machine = PurePosixPath(os.environ["CPP_WSL_TENDRA_MACHINE"])
    wsl = ["wsl", "-d", os.environ.get("CPP_WSL_DISTRO", "Ubuntu"), "--exec"]
    # The original i386 backend derives its local exception labels from signed
    # host addresses. Keep its heap below 2 GiB so GNU as can read those names.
    guest_dir = run([*wsl, "pwd"], tmp_path).strip()
    (tmp_path / "compiler.env").write_bytes(
        ('<TRANS "' + os.environ["CPP_WSL_QEMU_I386"] + ' -R 2013265920"\n').encode()
    )
    for source, dest in (("tendra_diamond.cpp", "sample.C"), ("corpus.h", "corpus.h")):
        (tmp_path / dest).write_bytes((FIXTURES / source).read_text().encode())
    run(
        [
            *wsl,
            str(machine / "bin/tcc1"),
            "-Y" + os.environ["CPP_WSL_TENDRA_ENV"],
            "-Yc++",
            "-Y" + guest_dir + "/compiler.env",
            "-c",
            "sample.C",
        ],
        tmp_path,
    )
    run(
        [
            *wsl,
            "i686-linux-musl-gcc",
            "-static",
            "-no-pie",
            "sample.o",
            "-Wl,--start-group",
            str(machine / "lib/sys/libcpp.a"),
            str(machine / "lib/sys/libtdf.a"),
            "-Wl,--end-group",
            "-o",
            "fixture",
        ],
        tmp_path,
    )
    oracle = run([*wsl, os.environ["CPP_WSL_QEMU_I386"], "./fixture"], tmp_path)
    data = {
        k: list(map(int, v)) for k, *v in (line.split() for line in oracle.splitlines())
    }
    _, right, shared, marker = data["offsets"]
    both, hidden, method, field, right_method = data["types"]
    pm, direct, member, null_method, null_field, right_value = data["values"]
    obj, *snapshot = data["object"]
    symbols = {
        parts[2]: int(parts[0], 16)
        for line in run([*wsl, "nm", "fixture"], tmp_path).splitlines()
        if len(parts := line.split()) == 3
    }
    if stripped:
        run([*wsl, "strip", "--strip-all", "fixture"], tmp_path)
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "tendra.i64"

    def verify(c):
        def query(addr, **kwargs):
            return c.call("cpp_evidence", addr=hex(addr), **kwargs)

        table_names = ("__vt__4Both", "__vt__4Both5Right", "__vt__4Both4Left4Root")
        for table_name in table_names:
            table = symbols[table_name]
            vfptr = bytes(snapshot).index(table.to_bytes(4, "little"))
            row = query(table, scope="tables", object_addr=hex(obj))
            assert row["evidence"] == "tendra_rtti" and row["class_name"] == "Both", row
            assert row["vfptr_offset"] == vfptr and row["offset_to_top"] == -vfptr
            assert [b["object_offset"] for b in row["bases"]] == [
                0,
                0,
                shared,
                right,
                shared,
            ]
            assert [b["name"] for b in row["bases"]] == [
                "Both",
                "Left",
                "Root",
                "Right",
                "Root",
            ]
            assert [b["virtual"] for b in row["bases"]] == [
                False,
                False,
                True,
                False,
                True,
            ]
            assert [b["parent"] for b in row["bases"]] == [None, 0, 1, 0, 3]
            assert all(b["public"] for b in row["bases"])
            assert c.call("cpp_evidence", scope="tables", start=hex(table), count=1)[
                "tables"
            ][0]["address"] == hex(table)
            page = query(table, offset=1, limit=1)
            assert page["bases"] == [
                {k: v for k, v in row["bases"][1].items() if k != "object_offset"}
            ]
            assert page["slots"] == row["slots"][1:2]
            if table_name.endswith("Right"):
                assert [s["this_adjustment"] for s in row["slots"]] == [-right, -right]
                assert row["slots"][-1]["target"] == hex(symbols["rf__4BothFv"])
        enum, union, ptr, array, sig, c_sig, floating, void, promoted = data["extra"]
        for td, kind, name in (
            (enum, "enum", "Channel"),
            (union, "union", "CorpusCell"),
            (floating, "fundamental", "double"),
            (void, "void", "void"),
            (promoted, "fundamental", "int"),
        ):
            item = query(td)
            assert (item["type_kind"], item["type_name"], item["subtype_count"]) == (
                kind,
                name,
                0,
            )
        assert query(array)["element_count"] == 3
        assert query(array)["subtypes"][0]["type_descriptor"] == hex(ptr)
        (target,) = query(ptr)["subtypes"]
        assert (
            target["type_descriptor"] == hex(union) and target["qualifier_flags"] == 3
        )
        for td, lang, count in ((sig, "C++", 4), (c_sig, "C", 3)):
            signature = query(td)
            params = signature["subtypes"]
            assert signature["linkage"] == lang and signature["subtype_count"] == count
            assert [(s["role"], s["type_kind"]) for s in params[:3]] == [
                ("return_type", "fundamental"),
                ("parameter", "reference"),
                ("parameter", "pointer"),
            ]
            assert params[2]["type_descriptor"] == hex(ptr)
            ref = query(int(params[1]["type_descriptor"], 16))
            assert ref["subtypes"][0]["type_name"] == "CorpusInner"
            page = query(td, offset=1, limit=1)
            assert page["subtypes"] == params[1:2] and page["next_offset"] == 2
        assert query(sig)["subtypes"][-1]["role"] == "ellipsis"
        assert query(both)["base_count"] == 5
        access = {b["name"]: b["access"] for b in query(hidden)["bases"]}
        assert access["Left"] == "private" and access["Right"] == "protected"
        if not stripped:
            signal_td, right_td = map(hex, data["runtime_types"])
            (thrown,) = [
                e
                for e in query(symbols["throw_signal"], scope="function")[
                    "observations"
                ]
                if e["kind"] == "throw"
            ]
            assert (
                thrown["type_descriptor"],
                thrown["type_name"],
                thrown["destructor"],
            ) == (signal_td, "Signal", hex(symbols["__dt__6Signal"]))
            (cast,) = [
                e
                for e in query(symbols["cross"], scope="function")["observations"]
                if e["kind"] == "dynamic_cast"
            ]
            assert cast["type_descriptor"] == right_td and cast["type_name"] == "Right"
            # The compiler emits the catch clause in a separate landing function.
            handlers = ast.literal_eval(
                c.python(
                    f"import ida_funcs,idautils\nprint(sorted({{f.start_ea for ref in idautils.CodeRefsTo({symbols['__TCPPLUS_catch']}, False) if (f:=ida_funcs.get_func(ref))}}))"
                )
            )
            matches = [
                event
                for addr in handlers
                for event in query(addr, scope="function")["observations"]
                if event["kind"] == "exception_match"
            ]
            assert any(
                event.get("type_descriptor") == signal_td
                and event.get("type_name") == "Signal"
                for event in matches
            ), matches
            assert query(both, scope="symbols")["kind"] == "type_descriptor"
            assert (
                c.call("cpp_evidence", scope="symbols", start=hex(both), count=1)[
                    "symbols"
                ][0]["abi"]
                == "tendra"
            )
        for td in (method, field, right_method):
            entry = query(td, scope="member_pointers")
            assert (
                entry["abi"] == "tendra" and entry["type_kind"] == "pointer_to_member"
            )
            assert c.call(
                "cpp_evidence", scope="member_pointers", start=hex(td), count=1
            )["member_pointers"][0]["address"] == hex(td)
            assert not query(td, scope="tables")["recognized"]

        def value(td, address, receiver=obj):
            return query(
                td,
                scope="member_pointers",
                member_value=hex(address),
                object_addr=hex(receiver),
            )["value"]

        assert value(field, member)["member_address"] == hex(obj + marker)
        assert value(field, null_field)["kind"] == "null_data_member"
        assert value(method, null_method)["kind"] == "null_member_function"
        assert value(method, direct)["target"] == hex(symbols["direct__4BothFv"])
        for td, address, receiver in (
            (method, pm, obj),
            (right_method, right_value, obj + right),
        ):
            decoded = value(td, address, receiver)
            assert decoded["target"] == hex(symbols["rf__4BothFv"]) and decoded[
                "adjusted_receiver"
            ] == hex(obj)
        assert not query(symbols["corpus_index"], scope="tables")["recognized"]

    with live_session(tmp_path / "fixture", load_exports=False) as c:
        c.python(f"import ida_bytes\nida_bytes.put_bytes({obj}, {bytes(snapshot)!r})")
        verify(c)
        check_recovery(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        verify(c)
        check_recovery(c, reopen=True)
        c.python(f"import ida_bytes\nida_bytes.patch_word({pm}+2, 0x7fff)")
        assert not c.call(
            "cpp_evidence", addr=hex(method), member_value=hex(pm), object_addr=hex(obj)
        )["recognized"]
        c.python(
            f"import ida_bytes\nref=ida_bytes.get_dword({method}+8)\nida_bytes.patch_dword(ref+8,ref)"
        )
        assert not c.call("cpp_evidence", addr=hex(method), scope="member_pointers")[
            "recognized"
        ]
        c.python(
            f"import ida_bytes\nref=ida_bytes.get_dword({data['extra'][4]}+8)\nida_bytes.patch_dword(ref+8,ref)"
        )
        assert not c.call("cpp_evidence", addr=hex(data["extra"][4]))["recognized"]
        c.python(
            f"import ida_bytes\nlink=ida_bytes.get_dword({both}+8)\nida_bytes.patch_dword(link+8,link)"
        )
        assert not c.call("cpp_evidence", addr=hex(both))["recognized"]
        assert not c.call(
            "cpp_evidence", addr=hex(symbols["__vt__4Both"]), scope="tables"
        )["recognized"]
