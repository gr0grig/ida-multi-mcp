"""Verify the AIX PowerPC ABI against LLVM's independent XCOFF symbols."""

import os
import re
import shutil
import subprocess

import pytest

from cpp_recovery_checks import check_recovery
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify


@pytest.mark.skipif(not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI")
@pytest.mark.parametrize(
    ("version", "arch", "width"),
    [
        (14, "powerpc", 4),
        (18, "powerpc", 4),
        (18, "powerpc64", 8),
        (19, "powerpc", 4),
        (19, "powerpc64", 8),
    ],
)
def test_xcoff_recovery(version, arch, width, tmp_path, monkeypatch):
    variable = f"CPP_WSL_CLANG{version}"
    compiler = os.environ.get(variable)
    if not compiler:
        pytest.skip(f"set {variable} for AIX XCOFF targets")
    wsl = ["wsl", "-d", "Ubuntu", "--exec"]
    for source in ("ti_c6000.cpp", "corpus.h"):
        shutil.copy(FIXTURES / source, tmp_path / source)
    binary = tmp_path / "fixture.o"
    subprocess.run(
        [
            *wsl,
            compiler,
            "-target",
            arch + "-ibm-aix7.2.0.0",
            "-O1",
            "-fno-inline",
            "-ffreestanding",
            "-nostdinc++",
            "-fintegrated-as",
            "-c",
            "ti_c6000.cpp",
            "-o",
            binary.name,
        ],
        cwd=tmp_path,
        check=True,
    )
    symbols_text = subprocess.check_output(
        [*wsl, "llvm-nm-18", "-n", binary.name], cwd=tmp_path, text=True
    )
    symbols = {
        name: int(value, 16)
        for value, name in re.findall(
            r"^([0-9a-fA-F]+) [TtDd] (\S+)$", symbols_text, re.M
        )
    }
    table = symbols["_ZTV4Both"]
    primary, secondary = table + 2 * width, table + 6 * width
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "recovery.i64"

    def verify(c):
        def read(ea, scope):
            return c.call("cpp_evidence", addr=hex(ea), scope=scope)

        first = read(primary, "tables")
        assert first["type_descriptor"] == hex(symbols["_ZTI4Both"])
        assert [(b["name"], b["offset"]) for b in first["bases"]] == [
            ("Both", 0),
            ("Left", 0),
            ("Right", width),
        ]
        other = read(secondary, "tables")
        assert other["vfptr_offset"] == width and other["offset_to_top"] == -width
        (adjustor,) = other["slots"]
        assert adjustor["this_adjustment"] == -width
        assert adjustor["thunk_target"] == hex(symbols["._ZN4Both1gEv"])
        names = ["_ZN4Both1fEv", "_ZN4Both1gEv", f"_ZThn{width}_N4Both1gEv"]
        for slot, name in zip(first["slots"] + [adjustor], names, strict=True):
            assert slot["target"] == hex(symbols["." + name])
            assert slot["function_descriptor"] == hex(symbols[name])
            assert slot["toc"] == hex(symbols["TOC"])
        dispatch = read(symbols["dispatch"], "function")
        assert dispatch["analyzed_address"] == hex(symbols[".dispatch"])
        (call,) = dispatch["observations"]
        assert call["evidence"] == "xcoff_descriptor_call"
        assert call["kind"] == "indirect_member_call" and call["slot_index"] == 0
        assert call["slot_offset"] == 0
        callback = read(symbols["corpus_read"], "function")
        (field,) = [
            row for row in callback["observations"] if row["kind"] == "indirect_call"
        ]
        assert (
            field["evidence"] == "xcoff_descriptor_call" and "slot_index" not in field
        )
        assert field["descriptor_field_offset"] == (12 if width == 4 else 16)
        page = c.call("cpp_evidence", scope="tables", start=hex(primary), count=1)
        assert page["tables"][0]["address"] == hex(primary)

    with live_session(binary, load_exports=False) as c:
        verify(c)
        check_recovery(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        verify(c)
        check_recovery(c, reopen=True)
        descriptor = symbols["_ZN4Both1fEv"]
        for offset, old, bad in [
            (0, symbols["._ZN4Both1fEv"], symbols["._ZN4Both1gEv"]),
            (width, symbols["TOC"], symbols["TOC"] + width),
            (2 * width, 0, width),
        ]:
            for value in (bad, old):
                c.python(
                    f"import ida_bytes; ida_bytes.patch_bytes({descriptor + offset}, ({value}).to_bytes({width}, 'big'))"
                )
                result = c.call("cpp_evidence", addr=hex(primary), scope="tables")
                assert result["recognized"] == (value == old)
        # Keep the entry load and branch intact but send the TOC load to r8.
        reader = symbols[".corpus_read"]
        load = "ld" if width == 8 else "lwz"
        c.python(f"""import ida_bytes, idautils, idc
loads = [ea for ea in idautils.FuncItems({reader})
         if idc.print_insn_mnem(ea) == {load!r}
         and idc.print_operand(ea, 0) == "r2"
         and idc.get_operand_value(ea, 1) == {width}]
ea, = loads
word = ida_bytes.get_dword(ea)
assert (word >> 21) & 31 == 2
ida_bytes.patch_dword(ea, (word & ~(31 << 21)) | (8 << 21))""")
        observations = c.call("cpp_evidence", addr=hex(reader), scope="function")[
            "observations"
        ]
        assert all(
            row.get("evidence") != "xcoff_descriptor_call" for row in observations
        )
