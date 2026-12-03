"""Cross-check Windows Itanium C++ recovery with the PE header and linker map."""

import struct

import pytest

from cpp_recovery_checks import check_recovery
from test_cpp_artifacts_gui import compile_fixture
from test_decomp_scan_gui import LIVE_IDA, live_session, save_and_verify
from test_win_unwind_gui import link_symbols


@pytest.mark.skipif(not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI")
@pytest.mark.parametrize("case", ["wdk71-ia64", "vc2010-ia64"])
def test_windows_ia64_descriptors(case, tmp_path, monkeypatch):
    binary, _ = compile_fixture(
        case, tmp_path, compiler_flags=("/EHsc",), linker_flags=("/map:fixture.map",)
    )
    image, symbols = link_symbols(tmp_path)
    data = binary.read_bytes()
    nt = struct.unpack_from("<I", data, 60)[0]
    assert data[nt : nt + 6] == b"PE\0\0\0\x02"
    optional = nt + 24
    assert struct.unpack_from("<H", data, optional)[0] == 0x20B
    assert struct.unpack_from("<Q", data, optional + 24)[0] == image
    gp_rva, size = struct.unpack_from("<II", data, optional + 112 + 8 * 8)
    assert gp_rva and size == 0
    gp = image + gp_rva
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "itanium.i64"

    def evidence(c, scope, addr):
        return c.call("cpp_evidence", scope=scope, addr=hex(addr))

    def verify(c):
        for base, method in (
            ("Branch", "?branch@Branch@sample@@UEAAHXZ"),
            ("Other", "?other@Other@sample@@UEAAHXZ"),
            ("Shared", "?shared@Diamond@sample@@UEAAHXZ"),
        ):
            suffix = f"Diamond@sample@@6B{base}@1@@"
            address = symbols["??_7" + suffix]
            row = evidence(c, "tables", address)
            assert (
                row["class_name"] == "sample::Diamond"
                and row["multiple"]
                and row["virtual"]
            ), row
            assert row["locator"] == hex(symbols["??_R4" + suffix])
            names = [b["name"] for b in row["bases"]]
            assert (
                names.count("sample::Shared") == 2
                and "sample::Other" in names
                and "sample::Branch" in names
            )
            slot = row["slots"][0]
            assert slot["function_descriptor"] == hex(symbols[method])
            assert slot["target"] == hex(symbols["." + method]) and slot[
                "global_pointer"
            ] == hex(gp)
            fn = evidence(c, "function", symbols[method])
            assert fn["analyzed_address"] == slot["target"] and fn[
                "global_pointer"
            ] == hex(gp)
        address = symbols["??_7Gadget@sample@@6BRight@1@@"]
        page = c.call("cpp_evidence", scope="tables", start=hex(address), count=1)
        assert (
            page["tables"][0]["address"] == hex(address)
            and int(page["next_start"], 16) > address
        )
        thunk = "?common@Gadget@sample@@W7EAAHXZ"
        secondary = evidence(c, "tables", address)["slots"][1]
        assert secondary["target"] == hex(symbols["." + thunk])
        assert secondary["function_descriptor"] == hex(symbols[thunk])
        assert secondary["thunk_target"] == hex(
            symbols[".?common@Gadget@sample@@UEAAHXZ"]
        )
        assert secondary["this_adjustment"] == -8
        assert secondary["adjustment_evidence"] == "ia64_instructions"
        assert secondary["thunk_transfer"] == "tail_jump"
        for name, index in (("left", 0), ("right", 1), ("shared", 0)):
            (ea,) = [
                v for k, v in symbols.items() if k.startswith(".?via_" + name + "@@")
            ]
            (call,) = evidence(c, "function", ea)["observations"]
            assert (
                call["kind"] == "indirect_member_call" and call["slot_index"] == index
            )
            assert (
                call["slot_offset"] == 8 * index
                and call["entry_load"] != call["gp_load"]
            )
        (cb,) = evidence(c, "function", symbols[".corpus_read"])["observations"]
        assert cb["kind"] == "indirect_call" and "slot_index" not in cb

    with live_session(binary, load_exports=False) as c:
        verify(c)
        check_recovery(c, decompiler=False)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        verify(c)
        check_recovery(c, reopen=True, decompiler=False)
        descriptor = symbols["?shared@Diamond@sample@@UEAAHXZ"]
        c.python(f"import ida_bytes; ida_bytes.patch_qword({descriptor + 8}, {gp + 8})")
        assert not evidence(c, "function", descriptor)["recognized"]
        table = symbols["??_7Diamond@sample@@6BShared@1@@"]
        row = evidence(c, "tables", table)
        assert not row["recognized"] or not row["slots"], row
        ea = symbols[".corpus_read"]
        (call,) = evidence(c, "function", ea)["observations"]
        gp_load = int(call["gp_load"], 16)
        bundle = gp_load & ~15
        shift = 5 + 41 * ((gp_load - bundle) // 6)
        c.python(f"""import ida_bytes
raw = int.from_bytes(ida_bytes.get_bytes({bundle}, 16), 'little')
assert (raw >> {shift}) & 63 == 0
ida_bytes.patch_bytes({bundle}, (raw | (1 << {shift})).to_bytes(16, 'little'))""")
        assert not evidence(c, "function", ea)["observations"]
        thunk = symbols[".?common@Gadget@sample@@W7EAAHXZ"]
        c.python(f"ida_bytes.patch_byte({thunk}, ida_bytes.get_byte({thunk}) | 32)")
        table = symbols["??_7Gadget@sample@@6BRight@1@@"]
        slot = evidence(c, "tables", table)["slots"][1]
        assert "this_adjustment" not in slot and "adjustment_evidence" not in slot
