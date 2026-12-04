"""Cross-check Windows C++ exception metadata against native execution and the linker."""

import re

import pytest

from test_cpp_artifacts_gui import compile_fixture
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify


def link_symbols(folder):
    link_map = (folder / "fixture.map").read_text()
    symbols = {
        m[1]: int(m[2], 16)
        for m in re.finditer(
            r"^\s*[0-9a-fA-F]+:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{8,16})\s",
            link_map,
            re.M,
        )
    }
    image = int(re.search(r"Preferred load address is ([0-9a-fA-F]+)", link_map)[1], 16)
    return image, symbols


@pytest.mark.parametrize(
    "case,flags,model",
    [
        ("vc2005-x64", (), "msvc_fh3"),
        ("vc2010-x64", (), "msvc_fh3"),
        ("wdk71-x64", (), "msvc_fh3"),
        ("clang-cl39-x64", (), "msvc_fh3"),
        ("clang-cl6-x64", (), "msvc_fh3"),
        ("msvc141-x64", (), "msvc_fh3"),
        ("clang-cl-x64", (), "msvc_fh3"),
        ("clang-cl23-x64", (), "msvc_fh3"),
        ("msvc-x64", ("/d2FH4-",), "msvc_fh3"),
        ("msvc-x64", (), "msvc_fh4"),
    ],
)
def test_windows_cpp_exceptions(case, flags, model, tmp_path, monkeypatch):
    if not LIVE_IDA:
        pytest.skip("set IDA_HEADLESS=1 or IDA_GUI")
    binary, native = compile_fixture(
        case,
        tmp_path,
        src=FIXTURES / "windows_exceptions.cpp",
        compiler_flags=("/EHsc", *flags),
        linker_flags=("/map:fixture.map", "kernel32.lib"),
    )
    assert native["results"] == [7, 13, 17, 19, 23, 5]
    image, symbols = link_symbols(tmp_path)
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "exceptions.i64"

    def verify(client):
        def read(key):
            begin, end, unwind, language_data = native[key]
            row = client.call(
                "cpp_evidence", scope="unwind", addr=hex(image + begin + 1)
            )
            assert row["recognized"] and "metadata_error" not in row, row
            assert row["range_start"] == hex(image + begin)
            assert row["range_end"] == hex(image + end)
            assert row["unwind_info"] == hex(image + unwind)
            if key != "seh":
                assert row["func_info"] == hex(image + language_data)
            return row

        body, cleanup, nested = (read(key) for key in ("catch", "cleanup", "nested"))
        assert body["model"] == cleanup["model"] == nested["model"] == model
        if case not in ("vc2005-x64", "wdk71-x64", "vc2010-x64"):
            assert (
                int(body["func_info"], 16) == symbols["$cppxdata$?catch_case@@YAHH@Z"]
            )
        assert int(body["personality"], 16) == symbols["__CxxFrameHandler" + model[-1]]
        handlers = body["handlers"]
        assert [h.get("type_name") for h in handlers] == [
            "FirstError",
            "SecondError",
            "int",
            None,
        ]
        assert [h["by_reference"] for h in handlers] == [True, True, False, False]
        assert [h.get("type_descriptor") for h in handlers[:3]] == [
            hex(symbols[n])
            for n in ("??_R0?AUFirstError@@@8", "??_R0?AUSecondError@@@8", "??_R0H@8")
        ]
        targets = {
            v
            for k, v in symbols.items()
            if k.startswith("?catch$") and "??catch_case@@" in k
        }
        assert {int(h["target"], 16) for h in handlers} == targets
        if model == "msvc_fh4":
            assert all(h["continuations"] for h in handlers)
            assert all(
                image + native["catch"][0] <= int(ea, 16) < image + native["catch"][1]
                for h in handlers
                for ea in h["continuations"]
            )
        assert body["ip_states"] and any(ip["state"] == 0 for ip in body["ip_states"])
        assert cleanup["handlers"] == []
        actions = {
            int(a["target"], 16) for a in cleanup["unwind_actions"] if a.get("target")
        }
        assert actions and actions <= {
            v
            for k, v in symbols.items()
            if ("?dtor$" in k and "cleanup_case" in k) or k.startswith("??1Guard@@")
        }
        assert {h["try_index"] for h in nested["handlers"]} == {0, 1}
        assert len({(h["try_low"], h["try_high"]) for h in nested["handlers"]}) == 2

        row = read("seh")
        assert row["model"] == "language_handler" and "handlers" not in row
        addr = body["address"]
        assert client.call("cpp_evidence", addr=addr) == body
        page = client.call("cpp_evidence", scope="unwind", start=addr, count=1, limit=1)
        assert page["unwind"][0]["address"] == addr and page["next_start"].startswith(
            "unwind:"
        )
        assert (
            int(
                client.call("cpp_evidence", start=page["next_start"], limit=1)[
                    "unwind"
                ][0]["address"],
                16,
            )
            == int(addr, 16) + 12
        )
        assert (
            client.call("cpp_evidence", start="symbols:0xffffffffffffffff", count=1)[
                "next_start"
            ]
            == "unwind:0x0"
        )
        assert not client.call(
            "cpp_evidence", scope="unwind", addr=hex(int(addr, 16) + 4)
        )["recognized"]
        assert not client.call(
            "cpp_evidence", scope="unwind", addr=handlers[0]["type_descriptor"]
        )["recognized"]
        for key in ("handlers", "unwind_actions", "ip_states"):
            pieces = []
            offset = 0
            while offset is not None:
                paged = client.call(
                    "cpp_evidence", scope="unwind", addr=addr, offset=offset, limit=1
                )
                pieces.extend(paged[key])
                offset = paged["next_offset"]
            assert pieces == body[key]
        return body

    with live_session(binary, load_exports=False) as client:
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        row = verify(client)
        if model == "msvc_fh4":
            address = int(row["address"], 16)
            temporary = image + 0x200000
            client.python(
                "import ida_segment, ida_bytes\n"
                f"assert ida_segment.set_segm_name(ida_segment.getseg({address}), 'except_idx')\n"
                f"assert ida_segment.add_segm(0,{temporary},{temporary + 4096},'test_chain','DATA')\n"
                f"ida_bytes.put_bytes({temporary}, bytes([0x21,0,0,0]) + ida_bytes.get_bytes({address}, 12))\n"
                f"ida_bytes.patch_dword({address}+8,0x200000)"
            )
            chained = client.call(
                "cpp_evidence", scope="unwind", addr=row["range_start"]
            )
            assert chained["primary_range_start"] == row["range_start"]
            assert (
                chained["handlers"] == row["handlers"]
                and chained["unwind_info"] == row["unwind_info"]
            )
            client.python(f"ida_bytes.patch_dword({temporary}+12,0x200000)")
            loop = client.call("cpp_evidence", scope="unwind", addr=row["range_start"])
            assert not loop["recognized"] and "chain" in loop["reason"]
            client.python(
                f"ida_bytes.patch_dword({address}+8,{int(row['unwind_info'], 16) - image})"
            )
        field = row["func_info"]
        if model == "msvc_fh3":
            client.python(
                f"import ida_bytes\nida_bytes.patch_dword({field}+4,0xffffffff)"
            )
        else:
            client.python(f"import ida_bytes\nida_bytes.patch_byte({field},0x80)")
        damaged = client.call("cpp_evidence", scope="unwind", addr=row["address"])
        assert "metadata_error" in damaged and "handlers" not in damaged


@pytest.mark.parametrize(
    "case",
    [
        "vc6-x86",
        "vc2003-x86",
        "vc2005-x86",
        "vc2010-x86",
        "vc2010-x64",
        "wdk71-x86",
        "wdk71-x64",
        "vc2005-x64",
        "msvc141-x86",
        "msvc141-x64",
        "clang-cl39-x86",
        "clang-cl6-x86",
        "clang-cl6-x64",
        "clang-cl-x86",
        "clang-cl23-x86",
        "clang-cl39-x64",
        "clang-cl-x64",
        "clang-cl23-x64",
        "msvc-x86",
        "msvc-x64",
    ],
)
def test_windows_throw_info(case, tmp_path, monkeypatch):
    if not LIVE_IDA:
        pytest.skip("set IDA_HEADLESS=1 or IDA_GUI")
    binary, native = compile_fixture(
        case,
        tmp_path,
        src=FIXTURES / "msvc_throw.cpp",
        compiler_flags=("/GX" if case.startswith(("vc6-", "vc2003-")) else "/EHsc",),
        linker_flags=("/map:fixture.map",),
    )
    assert native["results"] == [41, 43, 31, 47, 4, 4]
    _, symbols = link_symbols(tmp_path)
    throw = next(v for k, v in symbols.items() if k.lstrip("_") == "TI4?AUEvent@@")
    raiser = next(v for k, v in symbols.items() if k.startswith("?raise_event@@"))
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "throw.i64"

    def verify(client):
        row = client.call("cpp_evidence", scope="throw", addr=hex(throw))
        assert row["recognized"], row
        assert row["catchable_count"] == 4 and row["next_offset"] is None
        assert row["thrown_type"]["type_name"] == "Event"
        assert not row["forward_compatibility"]
        assert int(row["destructor"], 16) in {
            v for k, v in symbols.items() if k.startswith(("??1Event@@", "??_DEvent@@"))
        }
        types = {t["type_name"]: t for t in row["catchable_types"]}
        assert list(types) == ["Event", "Left", "Shared", "Right"]
        for name, size in zip(("Event", "Left", "Right", "Shared"), native["sizes"]):
            t = types[name]
            assert t["type_descriptor"] == hex(symbols[f"??_R0?AU{name}@@@8"])
            assert t["size_or_offset"] == size
            if name == "Shared":
                assert t["copy_function"] is None
            else:
                assert int(t["copy_function"], 16) in {
                    v
                    for k, v in symbols.items()
                    if k.startswith(f"??0{name}@@") and "BU0@@Z" in k
                }
        for name, displacement in zip(("Left", "Right"), native["offsets"]):
            assert types[name]["mdisp"] == displacement and types[name]["pdisp"] == -1
        shared = types["Shared"]
        assert shared["pdisp"] == 0 and shared["vdisp"] == 4
        assert (
            shared["mdisp"] + shared["pdisp"] + native["vbtables"][shared["vdisp"] // 4]
            == native["offsets"][2]
        )
        paged = client.call("cpp_evidence", scope="throw", addr=hex(throw), limit=2)
        assert paged["next_offset"] == 2
        second = client.call(
            "cpp_evidence", scope="throw", addr=hex(throw), limit=2, offset=2
        )
        assert second["next_offset"] is None
        assert (
            paged["catchable_types"] + second["catchable_types"]
            == row["catchable_types"]
        )
        function = client.call("cpp_evidence", scope="function", addr=hex(raiser))
        refs = [
            r for r in function["observations"] if r["kind"] == "throw_info_reference"
        ]
        assert len(refs) == 1 and refs[0]["throw_info"] == hex(throw)
        assert refs[0]["type_name"] == "Event" and refs[0]["catchable_count"] == 4
        assert not client.call(
            "cpp_evidence", scope="throw", addr=shared["type_descriptor"]
        )["recognized"]
        return row

    with live_session(binary, load_exports=False) as client:
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        row = verify(client)
        client.python(
            f"import ida_bytes\nida_bytes.patch_dword({row['catchable_array']}, 0x10000)"
        )
        assert not client.call("cpp_evidence", scope="throw", addr=hex(throw))[
            "recognized"
        ]


@pytest.mark.parametrize(
    "case,version,buffer",
    [
        ("vc6-x86", 1, False),
        ("vc2003-x86", 1, False),
        ("vc2005-x86", 3, False),
        ("vc2010-x86", 3, False),
        ("wdk71-x86", 3, False),
        ("msvc141-x86", 3, False),
        ("msvc-x86", 3, False),
        ("clang-cl39-x86", 3, False),
        ("clang-cl6-x86", 3, False),
        ("clang-cl-x86", 3, False),
        ("clang-cl23-x86", 3, False),
        ("msvc141-x86", 3, True),
        ("msvc-x86", 3, True),
        ("clang-cl-x86", 3, True),
        ("clang-cl23-x86", 3, True),
    ],
)
def test_windows_x86_frame_info(case, version, buffer, tmp_path, monkeypatch):
    if not LIVE_IDA:
        pytest.skip("set IDA_HEADLESS=1 or IDA_GUI")
    flags = ("/GX" if case.startswith(("vc6-", "vc2003-")) else "/EHsc",)
    if buffer:
        flags += ("/GS", "/DTEST_FRAME_BUFFER")
    binary, native = compile_fixture(
        case,
        tmp_path,
        src=FIXTURES / "windows_exceptions.cpp",
        compiler_flags=flags,
        linker_flags=("/map:fixture.map", "kernel32.lib"),
    )
    assert native["results"] == [7, 13, 17, 19, 23, 5]
    image, symbols = link_symbols(tmp_path)
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "frame.i64"

    def verify(client):
        def read(func, key):
            addr = symbols[f"?{func}_case@@YAHH@Z"]
            result = client.call("cpp_evidence", scope="unwind", addr=hex(addr + 1))
            assert result["recognized"], result
            assert result["function"] == hex(addr)
            assert result["format_version"] == version
            assert ("eh_flags" in result) == (version == 3)
            assert result["registration_handler"] == hex(image + native[key][0])
            assert (
                int(result["personality"], 16)
                == symbols[
                    "___CxxFrameHandler3" if version == 3 else "___CxxFrameHandler"
                ]
            )
            for pointer in (result["address"], result["registration_handler"]):
                exact = client.call("cpp_evidence", scope="unwind", addr=pointer)
                assert (
                    exact["handlers"] == result["handlers"]
                    and exact["address"] == result["address"]
                )
            return result

        catch = read("catch", "catch_frame")
        if buffer and case.startswith("msvc"):
            stub = catch["registration_handler"]
            prefix = client.python(
                f"import ida_bytes\nprint(ida_bytes.get_bytes({stub}, 6).hex())"
            )
            assert bytes.fromhex(prefix).lstrip(b"\x90").startswith(b"\x8b\x54\x24\x08")
        cleanup = read("cleanup", "cleanup_frame")
        nested = read("nested", "nested_frame")
        hs = catch["handlers"]
        assert [h.get("type_name") for h in hs] == [
            "FirstError",
            "SecondError",
            "int",
            None,
        ]
        assert [h["by_reference"] for h in hs] == [True, True, False, False]
        assert [h["type_descriptor"] for h in hs[:3]] == [
            hex(symbols[n])
            for n in ("??_R0?AUFirstError@@@8", "??_R0?AUSecondError@@@8", "??_R0H@8")
        ]
        targets = {int(h["target"], 16) for h in hs}
        for h, label in zip(hs, ("first", "second", "integer", "fallback")):
            executed = image + native[label][0]
            assert max(a for a in targets if a <= executed) == int(h["target"], 16)
        mapped_targets = {
            v
            for k, v in symbols.items()
            if "catch_case" in k
            and (k.startswith("__catch$") or k.startswith("?catch$"))
        }
        if mapped_targets:
            assert targets == mapped_targets
        assert cleanup["handlers"] == [] and any(
            a.get("target") for a in cleanup["unwind_actions"]
        )
        assert {h["try_index"] for h in nested["handlers"]} == {0, 1}
        assert not client.call(
            "cpp_evidence", scope="unwind", addr=hex(symbols["?seh_case@@YAHH@Z"])
        )["recognized"]
        assert not client.call(
            "cpp_evidence", scope="unwind", addr=hex(image + native["seh_frame"][0])
        )["recognized"]
        ea = catch["address"]
        assert client.call("cpp_evidence", addr=ea)["handlers"] == hs
        page = client.call("cpp_evidence", scope="unwind", start=ea, count=1, limit=1)
        assert page["unwind"][0]["address"] == ea and page["scanned"] == 1
        assert page["next_start"] == "unwind:" + hex(int(ea, 16) + 4)
        later = client.call("cpp_evidence", start=page["next_start"], count=1)
        assert later["scanned"] == 1 and not later["unwind"]
        details = client.call("cpp_evidence", scope="unwind", addr=ea, limit=2)
        assert details["next_offset"] == 2
        second = client.call("cpp_evidence", scope="unwind", addr=ea, limit=2, offset=2)
        assert details["handlers"] + second["handlers"] == hs
        return catch

    with live_session(binary, load_exports=False) as client:
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        row = verify(client)
        if case == "msvc-x86":
            store = row["registration_store"]
            original = client.python(
                f"import ida_bytes\nprint(ida_bytes.get_bytes({store}, ida_bytes.get_item_size({store})).hex())"
            )
            client.python(
                f"ida_bytes.patch_bytes({store}, bytes([0x90])*{len(bytes.fromhex(original))})"
            )
            assert not client.call(
                "cpp_evidence", scope="unwind", addr=row["function"]
            )["recognized"]
            client.python(
                f"ida_bytes.patch_bytes({store}, bytes.fromhex('{original}'))"
            )
            # A v2 record ends after its exception specification pointer. Put it
            # at the segment boundary so reading the v3 flags would fail.
            end = 0x30001000
            client.python(
                f"import ida_segment, ida_bytes\n"
                f"assert ida_segment.add_segm(0, {end - 4096}, {end}, 'frame_versions', 'DATA')\n"
                f"ida_bytes.put_bytes({end - 32}, (0x19930521).to_bytes(4,'little') + ida_bytes.get_bytes({row['address']}+4, 28))\n"
                f"ida_bytes.put_bytes({end - 256}, (0x19930522).to_bytes(4,'little') + bytes(32))"
            )
            previous = client.call("cpp_evidence", scope="unwind", addr=hex(end - 32))
            assert (
                previous["handlers"] == row["handlers"]
                and previous["format_version"] == 2
            )
            assert "eh_flags" not in previous
            assert not client.call("cpp_evidence", scope="unwind", addr=hex(end - 256))[
                "recognized"
            ]
        client.python(
            f"import ida_bytes\nida_bytes.patch_dword({row['address']}+4,0xffffffff)"
        )
        assert not client.call("cpp_evidence", scope="unwind", addr=row["address"])[
            "recognized"
        ]


@pytest.mark.parametrize(
    "case",
    [
        "vc6-x86",
        "vc2003-x86",
        "vc2005-x64",
        "vc2010-x86",
        "vc2010-x64",
        "wdk71-x86",
        "wdk71-x64",
        "msvc-x86",
        "msvc-x64",
        "clang-cl6-x86",
        "clang-cl6-x64",
        "clang-cl-x86",
        "clang-cl-x64",
        "clang-cl23-x86",
        "clang-cl23-x64",
    ],
)
@pytest.mark.parametrize("model", ["vmb", "vmg"])
def test_windows_member_pointer_throw(case, model, tmp_path, monkeypatch):
    if not LIVE_IDA:
        pytest.skip("set IDA_HEADLESS=1 or IDA_GUI")
    flags = "/GX" if case.startswith(("vc6-", "vc2003-")) else "/EHsc"
    binary, native = compile_fixture(
        case,
        tmp_path,
        src=FIXTURES / "msvc_member_pointer.cpp",
        compiler_flags=(flags, "/" + model),
    )
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary) as client:
        for label, owner, size in zip(
            ("single", "multiple", "virtual"),
            ("Left", "Multiple", "Virtual"),
            native["sizes"],
            strict=True,
        ):
            function = client.call(
                "cpp_evidence", scope="function", addr=client.exports["throw_" + label]
            )
            (ref,) = [
                r
                for r in function["observations"]
                if r["kind"] == "throw_info_reference"
            ]
            row = client.call("cpp_evidence", scope="throw", addr=ref["throw_info"])
            (entry,) = row["catchable_types"]
            assert ref["type_name"] == entry["type_name"] == f"int ({owner}::*)(void)"
            assert entry["size_or_offset"] == size

            width = 8 if case.endswith("x64") else 4
            storage = int(client.exports["storage"], 16)
            relative, *tail = native[label]
            target = storage + relative
            data = target.to_bytes(width, "little") + bytes(tail)
            client.python(
                f"import ida_bytes; ida_bytes.patch_bytes({storage}, {data!r})"
            )

            def decode(address):
                return client.call(
                    "cpp_evidence",
                    scope="throw",
                    addr=ref["throw_info"],
                    member_value=address,
                )

            page = client.call(
                "cpp_evidence",
                scope="member_pointers",
                start=ref["throw_info"],
                count=1,
            )
            (found,) = page["member_pointers"]
            assert found["address"] == ref["throw_info"] and found["size"] == size
            assert found["type_name"] == entry["type_name"]
            value = decode(hex(storage))["value"]
            assert (
                value
                == client.call(
                    "cpp_evidence", addr=found["address"], member_value=hex(storage)
                )["value"]
            )
            assert value["size"] == size and int(value["entry"], 16) == target
            adjustment = native["receiver"][0] if label == "multiple" else 0
            assert value["this_adjustment"] == adjustment
            if label == "single":
                assert value["kind"] == "virtual_member_function", value
                assert value["slot_index"] == 1
            if (
                label == "single"
                and case.startswith(("wdk71-", "vc2010-"))
                and model == "vmg"
            ):
                assert (
                    decode(client.exports["single"])["value"]["kind"]
                    == "null_member_function"
                )
            elif label == "single" and not (
                model == "vmg" and case.startswith(("vc6-", "vc2003-", "vc2005-"))
            ):
                linked = decode(client.exports["single"])
                assert (
                    linked["recognized"] and linked["value"]["entry"] == value["entry"]
                )
            if label != "single":
                assert value["kind"] == "member_function"
            if model == "vmg":
                assert value["representation_candidates"] == ["general"]
                assert value["vbptr_offset"] == value["vbtable_offset"] == 0
            elif width == 8 and label != "single":
                assert value["representation_candidates"] == ["multiple", "virtual"]
                assert "vbtable_offset" not in value

            # Nullness depends only on the entry, even with a nonzero trailing word.
            null = bytes(width) + b"\xff" * (size - width)
            client.python(f"ida_bytes.patch_bytes({storage}, {null!r})")
            assert decode(hex(storage))["value"]["kind"] == "null_member_function"
            client.python(
                f"ida_bytes.patch_bytes({storage}, {storage.to_bytes(width, 'little')!r})"
            )
            assert not decode(hex(storage))["recognized"]


def test_windows_member_pointer_evidence_requires_valid_bytes(tmp_path, monkeypatch):
    if not LIVE_IDA:
        pytest.skip("set IDA_HEADLESS=1 or IDA_GUI")
    binary, _ = compile_fixture(
        "clang-cl6-x64",
        tmp_path,
        src=FIXTURES / "msvc_member_pointer.cpp",
        compiler_flags=("/EHsc", "/vmb"),
    )
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary) as client:
        function = client.call(
            "cpp_evidence", scope="function", addr=client.exports["throw_single"]
        )
        (ref,) = [
            r for r in function["observations"] if r["kind"] == "throw_info_reference"
        ]
        throw = ref["throw_info"]
        address = client.exports["single"]
        row = client.call(
            "cpp_evidence", scope="throw", addr=throw, member_value=address
        )
        target = row["value"]["entry"]
        assert row["value"]["slot_index"] == 1
        # The old Clang entry restores rsp before jumping to the slot loaded in r10.
        # A jump through r11 is a different operation, even with the same preceding loads.
        client.python(
            f"import ida_bytes; assert ida_bytes.get_bytes({target}+15,3) == bytes.fromhex('49ffe2');"
            f"ida_bytes.patch_byte({target}+17, 0xe3)"
        )
        value = client.call("cpp_evidence", addr=throw, member_value=address)["value"]
        assert value["entry"] == target and "slot_index" not in value

        empty = 0x30000000
        client.python(
            f"import ida_segment; assert ida_segment.add_segm(0,{empty},{empty + 4096},'empty','DATA')"
        )
        assert not client.call("cpp_evidence", addr=throw, member_value=hex(empty))[
            "recognized"
        ]
        # Use a valid data size for a non-method type. The PE scan must validate both.
        td = row["thrown_type"]["type_descriptor"]
        client.python(f"ida_bytes.patch_bytes({td}+16, b'.H'+bytes(1))")
        assert (
            client.call("cpp_evidence", scope="throw", addr=throw)["thrown_type"][
                "type_name"
            ]
            == "int"
        )
        assert not client.call("cpp_evidence", addr=throw, member_value=address)[
            "recognized"
        ]
        assert not client.call(
            "cpp_evidence", scope="member_pointers", start=throw, count=1
        )["member_pointers"]


@pytest.mark.parametrize(
    "case",
    [
        "vc6-x86",
        "vc2003-x86",
        "vc2005-x86",
        "vc2005-x64",
        "vc2010-x86",
        "vc2010-x64",
        "wdk71-x86",
        "wdk71-x64",
        "msvc141-x64",
        "msvc-x86",
        "msvc-x64",
        "clang-cl39-x86",
        "clang-cl6-x86",
        "clang-cl6-x64",
        "clang-cl-x86",
        "clang-cl-x64",
        "clang-cl23-x86",
        "clang-cl23-x64",
    ],
)
@pytest.mark.parametrize("model", ["vmb", "vmg"])
def test_windows_data_member_pointer(case, model, tmp_path, monkeypatch):
    if not LIVE_IDA:
        pytest.skip("set IDA_HEADLESS=1 or IDA_GUI")
    flags = "/GX" if case.startswith(("vc6-", "vc2003-")) else "/EHsc"
    binary, native = compile_fixture(
        case,
        tmp_path,
        src=FIXTURES / "msvc_data_member.cpp",
        compiler_flags=(flags, "/" + model),
    )
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    width = 8 if case.endswith("x64") else 4

    def verify(client):
        buf = int(client.exports["storage"], 16)
        obj = buf + 80
        pdisp, vdisp, virtual_field, vf_rva, vb_rva = native["vbase"]

        def patch(address, data):
            client.python(
                f"import ida_bytes; ida_bytes.patch_bytes({address}, {data!r})"
            )

        def words(values):
            return b"".join(w.to_bytes(4, "little", signed=True) for w in values)

        patch(obj, (buf + vf_rva).to_bytes(width, "little"))
        patch(obj + pdisp, (buf + vb_rva).to_bytes(width, "little"))
        for label, field_offset in zip(
            ("plain", "poly", "multi", "virt", "const"), native["offsets"], strict=True
        ):
            f = client.call(
                "cpp_evidence", scope="function", addr=client.exports["throw_" + label]
            )
            (ref,) = [
                o for o in f["observations"] if o["kind"] == "throw_info_reference"
            ]
            ti = ref["throw_info"]
            (info,) = client.call(
                "cpp_evidence", scope="member_pointers", start=ti, count=1
            )["member_pointers"]
            assert info["address"] == ti and info["pointee_kind"] == "data"
            assert info["type_name"] == ref["type_name"]
            field, null = native[label], native["n" + label]
            assert info["size"] == 4 * len(field)
            patch(buf, words(field))
            patch(buf + 32, words(null))

            def decode(addr=buf, **args):
                return client.call(
                    "cpp_evidence", addr=ti, member_value=hex(addr), **args
                )

            raw = decode()["value"]
            if len(field) == 1 and field[0] in (0, -1):
                assert (
                    raw["kind"] == "ambiguous_data_member"
                    and "member_address" not in raw
                )
            val = decode(member_null=hex(buf + 32), object_addr=hex(obj))["value"]
            assert val["kind"] == "data_member" and val["member_offset"] == field[0]
            assert int(val["member_address"], 16) == obj + field_offset, (
                label,
                val,
                native,
            )
            assert (
                decode(buf + 32, member_null=hex(buf + 32))["value"]["kind"]
                == "null_data_member"
            )
            null_raw = decode(buf + 32)["value"]
            assert null_raw["kind"] == (
                "ambiguous_data_member" if len(null) == 1 else "null_data_member"
            )
            if label == "plain":
                # Signed offsets survive even when the field lies before the owner.
                patch(buf, words([-4, *field[1:]]))
                signed = decode(object_addr=hex(obj))["value"]
                assert signed["member_address"] == hex(obj - 4)
                patch(buf + 32, words([19, *null[1:]]))
                assert not decode(member_null=hex(buf + 32))["recognized"]
            if label == "virt":
                patch(buf, words([*field[:-1], 3]))
                assert not decode()["recognized"]
                patch(buf, words(native["virtual_base_field"]))
                val = decode(object_addr=hex(obj))["value"]
                assert val["vbptr_offset"] == pdisp and val["vbtable_offset"] == 4
                assert val["virtual_base_displacement"] == vdisp
                assert int(val["member_address"], 16) == obj + virtual_field
                if len(field) == 2:
                    assert val["vbptr_evidence"] == "complete_owner_rtti"
                    patch(obj, bytes(width))
                    unresolved = decode(object_addr=hex(obj))["value"]
                    assert (
                        "unresolved_reason" in unresolved
                        and "member_address" not in unresolved
                    )
                    patch(obj, (buf + vf_rva).to_bytes(width, "little"))

    with live_session(binary) as client:
        verify(client)
        if case == "vc2010-x64":
            saved = tmp_path / "data-member.i64"
            save_and_verify(client, saved)
    if case == "vc2010-x64":
        with live_session(saved) as client:
            verify(client)


@pytest.mark.parametrize(
    "case",
    [
        "vc6-x86",
        "vc2010-x64",
        "wdk71-x86",
        "wdk71-x64",
        "msvc-x64",
        "clang-cl6-x86",
        "clang-cl-x86",
        "clang-cl-x64",
        "clang-cl23-x86",
        "clang-cl23-x64",
    ],
)
def test_windows_pointers_to_callback_array_and_method_fields(
    case, tmp_path, monkeypatch
):
    if not LIVE_IDA:
        pytest.skip("set IDA_HEADLESS=1 or IDA_GUI")
    flags = "/GX" if case == "vc6-x86" else "/EHsc"
    binary, native = compile_fixture(
        case,
        tmp_path,
        src=FIXTURES / "msvc_nested_member.cpp",
        compiler_flags=(flags, "/vmb"),
    )
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary) as client:
        for name, delta in zip(
            ("callback", "array", "method"), native["offsets"], strict=True
        ):
            f = client.call(
                "cpp_evidence", addr=client.exports["throw_" + name], scope="function"
            )
            (ref,) = [
                o for o in f["observations"] if o["kind"] == "throw_info_reference"
            ]
            ti = ref["throw_info"]
            info = client.call("cpp_evidence", scope="member_pointers", addr=ti)
            assert info["recognized"] and info["pointee_kind"] == "data"
            assert "Members::*" in info["type_name"]
            field = client.call(
                "cpp_evidence", addr=ti, member_value=client.exports[name + "_field"]
            )["value"]
            assert field["kind"] == "data_member" and field["member_offset"] == delta
