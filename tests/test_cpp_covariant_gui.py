"""Cross-check receiver and result adjustments against actual virtual calls."""

import pytest

from test_cpp_artifacts_gui import compile_fixture
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify

pytestmark = pytest.mark.skipif(
    not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI"
)


def signed_component(client, address, width):
    read = "get_dword" if width == 4 else "get_qword"
    value = int(client.python(f"import ida_bytes;print(ida_bytes.{read}({address}))"))
    sign = 1 << (width * 8 - 1)
    return (value ^ sign) - sign


def check_tables(client, case, native, width):
    image = (
        int(client.python("import ida_nalt;print(ida_nalt.get_imagebase())"))
        if "pie" in case
        else 0
    )
    if case.startswith("gcc34-"):
        for kinds in ("ff", "vf"):
            assert native["null_" + kinds] == [native[kinds][3]]
    for kinds in ("ff", "fv", "vf", "vv"):
        table, receiver_delta, output_table, output_delta, method = native[kinds]
        row = client.call("cpp_evidence", addr=hex(image + table), limit=1)
        slot = row["slots"][0]
        component = 4 if row.get("slot_encoding") == "relative32" else width
        evidence = [slot]
        if "stripped" in case:
            assert slot.get("adjustment_evidence") != "itanium_symbol"
            assert (
                slot["return_adjustment_evidence"] == "ppc64_instructions"
                and slot["return_null_preserved"]
            )
        else:
            symbol = client.call(
                "cpp_evidence",
                addr=slot["target"]
                if "hppa" in case
                else slot.get("function_descriptor", slot["target"]),
                scope="symbols",
            )
            assert symbol["kind"] == "covariant_return_thunk"
            assert symbol["adjustment_evidence"] == "itanium_symbol"
            evidence.append(symbol)
        for item in evidence:
            assert int(item["implementation_target"], 16) == image + (
                method & ~1 if "thumb" in case else method
            ), item
            for kind, base, expected, fixed, virtual in (
                (kinds[0], table, receiver_delta, "this_adjustment", "vcall_offset"),
                (
                    kinds[1],
                    output_table,
                    output_delta,
                    "return_adjustment",
                    "return_vbase_offset",
                ),
            ):
                if kind == "v":
                    assert item[fixed] == 0
                    assert (
                        signed_component(
                            client, image + base + item[virtual], component
                        )
                        == expected
                    )
                else:
                    assert item[fixed] == expected and virtual not in item


@pytest.mark.parametrize(
    "case",
    (
        "android-x64-elf",
        "android-x86-elf",
        "android-arm64-elf",
        "android-thumb-elf",
        "gcc-elf",
        "open64-i386-elf",
        "open64-x64-elf",
        "open64-424-i386-elf",
        "open64-424-x64-elf",
        "clang35-elf",
        "clang-elf",
        "gcc15-x64-elf",
        "gcc16-x64-elf",
        "clang22-x64-elf",
        "clang22-x64-elf-relative",
        "clang23-x64-elf",
        "clang23-x64-elf-relative",
        "nvhpc26-x64-elf",
        "zig017-x64-elf",
        "zig017-x64-elf-relative",
        "icpx26-x64-elf",
        "icpx26-x64-elf-relative",
        "clang-x64-elf-relative",
        "arm64-elf",
        "gcc-ppc32-elf",
        "gcc34-ppc32-elf",
        "gcc-riscv64-elf",
        "gcc41-ppc64v1-elf",
        "gcc-sh4-elf",
        "gcc54-sh4-elf",
        "gcc64-sh4eb-elf",
        "gcc-hppa-elf",
        "gcc-ppc64v1-elf",
        "clang19-ppc64v1-elf",
        "gcc41-ppc64v1-elf-stripped",
        "gcc-ppc64v1-elf-pie-stripped",
        "clang19-ppc64v1-elf-stripped",
    ),
)
def test_covariant_thunks(case, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture(case, tmp_path, src=FIXTURES / "cpp_covariant.cpp")
    with binary.open("rb") as file:
        ident = file.read(5)
    assert ident[:4] == b"\x7fELF"
    width = {1: 4, 2: 8}[ident[4]]
    saved = tmp_path / "covariant.i64"
    with live_session(binary, load_exports=False) as client:
        check_tables(client, case, native, width)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        check_tables(client, case, native, width)


def test_covariant_requires_matching_null_guard(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    case = "gcc-ppc64v1-elf-pie-stripped"
    binary, native = compile_fixture(case, tmp_path, src=FIXTURES / "cpp_covariant.cpp")
    with live_session(binary, load_exports=False) as client:
        image = int(client.python("import ida_nalt;print(ida_nalt.get_imagebase())"))
        table = hex(image + native["ff"][0])

        def slot():
            return client.call("cpp_evidence", addr=table, limit=1)["slots"][0]

        before = slot()
        assert before["return_null_preserved"]
        helper = before["thunk_target"]
        assert helper != before["implementation_target"]
        branch = int(
            client.python(
                f"import idautils,idc;print(next(ea for ea in idautils.FuncItems({helper}) if idc.print_insn_mnem(ea)=='beq'))"
            )
        )
        original = int(
            client.python(f"import ida_bytes;print(ida_bytes.get_dword({branch}))")
        )
        # Change only the condition-register field tested by beq.
        client.python(
            f"import ida_bytes;ida_bytes.patch_dword({branch},{original ^ (4 << 16)})"
        )
        damaged = slot()
        assert damaged["this_adjustment"] == native["ff"][1]
        assert (
            "return_adjustment" not in damaged
            and "implementation_target" not in damaged
        )
        client.python(f"import ida_bytes;ida_bytes.patch_dword({branch},{original})")
        assert slot() == before


def test_invalid_covariant_symbol_offsets(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture(
        "gcc-elf", tmp_path, src=FIXTURES / "cpp_covariant.cpp"
    )
    with live_session(binary, load_exports=False) as client:
        table = hex(native["ff"][0])
        entry = client.call("cpp_evidence", addr=table, limit=1)["slots"][0]["target"]
        for malformed in (
            "_ZTch0_h1_N2FF3getE",
            "_ZTcv0_h8_N2FF3getEi",
            "_ZTch0_h9223372036854775808_N2FF3getEi",
        ):
            client.python(
                f"import ida_name;assert ida_name.set_name({entry}, {malformed!r}, ida_name.SN_NOWARN)"
            )
            symbol = client.call("cpp_evidence", addr=entry, scope="symbols")
            assert (
                "adjustment_evidence" not in symbol
                and "implementation_target" not in symbol
            )
            slot = client.call("cpp_evidence", addr=table, limit=1)["slots"][0]
            assert "this_adjustment" not in slot and "return_adjustment" not in slot
