"""Cross-check ARM EHABI entries and C++ catch tables against live target programs."""

import os
from pathlib import Path
import re

import pytest

from test_cpp_artifacts_gui import compile_atfe, run
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify

pytestmark = pytest.mark.skipif(
    not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI"
)


@pytest.mark.parametrize("stripped", [False, True])
@pytest.mark.parametrize("compiler", ["gcc", "clang", "atfe"])
def test_arm_cpp_unwind(compiler, stripped, tmp_path, monkeypatch):
    if not os.environ.get("CPP_WSL_DISTRO"):
        pytest.skip("set CPP_WSL_DISTRO")
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    src = FIXTURES / "arm_exceptions.cpp"
    if compiler == "atfe":
        binary, output = compile_atfe(src, tmp_path)
    else:
        key = "CPP_WSL_ARM32_GXX" if compiler == "gcc" else "CPP_WSL_ARM32_CLANG"
        for setting in (key, "CPP_WSL_QEMU_ARM32", "CPP_WSL_ARM32_SYSROOT"):
            if not os.environ.get(setting):
                pytest.skip("set " + setting)
        source = run([*wsl, "wslpath", "-a", src.as_posix()], tmp_path).strip()
        run(
            [
                *wsl,
                os.environ[key],
                "-march=armv7-a",
                "-mfpu=vfpv3-d16",
                "-mthumb",
                "-O1",
                "-fno-inline",
                "-fno-pie",
                "-no-pie",
                source,
                "-o",
                "fixture.elf",
            ],
            tmp_path,
        )
        binary = tmp_path / "fixture.elf"
        output = run(
            [
                *wsl,
                os.environ["CPP_WSL_QEMU_ARM32"],
                "-L",
                os.environ["CPP_WSL_ARM32_SYSROOT"],
                "./fixture.elf",
            ],
            tmp_path,
        )
    assert output.strip() == "7 13 17 23 4"
    report = run([*wsl, "readelf", "--unwind", binary.name], tmp_path)
    nm = {
        name: int(addr, 16)
        for line in run(
            [*wsl, "nm", "--defined-only", binary.name], tmp_path
        ).splitlines()
        if len(p := line.split()) == 3
        for addr, _, name in [p]
    }
    if stripped:
        # Keep the independent readelf/nm reference from the original link above.
        if not os.environ.get("CPP_LLVM_BIN"):
            pytest.skip("set CPP_LLVM_BIN")
        run(
            [
                Path(os.environ["CPP_LLVM_BIN"]) / "llvm-objcopy.exe",
                "--strip-all",
                binary.name,
            ],
            tmp_path,
        )
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "unwind.i64"

    def verify(c):
        for name in ("catch_case", "cleanup_case"):
            code = nm[name] & ~1
            expected = re.search(
                r"^0x([a-f0-9]+) <"
                + name
                + r">: @0x([a-f0-9]+)\s+Personality routine: 0x([a-f0-9]+)",
                report,
                re.M,
            )
            assert expected, report
            row = c.call("cpp_evidence", scope="unwind", addr=hex(code + 2))
            assert (
                row["recognized"]
                and row["model"] == "generic"
                and "lsda_error" not in row
            ), row
            assert row["range_start"] == hex(code) == hex(int(expected[1], 16))
            assert row["extab"] == hex(int(expected[2], 16)) and row[
                "personality"
            ] == hex(int(expected[3], 16) & ~1)
            if (
                stripped
                and compiler == "atfe"
                and not row["personality_name"].endswith("__gxx_personality_v0")
            ):
                assert "call_sites" not in row and "lsda" not in row
                continue
            assert (
                row["personality_name"].endswith("__gxx_personality_v0")
                and row["unwind_bytes"]
            )
            assert c.call("cpp_evidence", addr=row["address"]) == row
            first = c.call("cpp_evidence", scope="unwind", addr=row["address"], limit=1)
            sites = first["call_sites"][:]
            while first["next_offset"] is not None:
                first = c.call(
                    "cpp_evidence",
                    scope="unwind",
                    addr=row["address"],
                    limit=1,
                    offset=first["next_offset"],
                )
                sites.extend(first["call_sites"])
            assert sites == row["call_sites"]
            actions = [act for site in sites for act in site["actions"]]
            assert all(
                code <= int(site["landing_pad"], 16) < int(row["next_range_start"], 16)
                for site in sites
                if site["landing_pad"]
            )
            if name == "catch_case":
                catches = {
                    a["type_name"]: int(a["type_descriptor"], 16)
                    for a in actions
                    if a["kind"] == "catch"
                }
                assert catches == {
                    "FirstError": nm["_ZTI10FirstError"],
                    "SecondError": nm["_ZTI11SecondError"],
                }, row
                assert any(a["kind"] == "catch_all" for a in actions), row
            else:
                assert any(a["kind"] == "cleanup" for a in actions), row
        # Match the raw opcode bytes for compact records independently decoded by binutils.
        checked = set()
        for block in report.split("\n\n"):
            head = re.search(r"^0x([0-9a-f]+) <[^>]+>: (.+)$", block, re.M)
            if not head:
                continue
            encoding = head[2]
            if "[cantunwind]" in encoding:
                key = "cantunwind"
            elif "Compact model index:" in block:
                key = "external" if encoding.startswith("@") else "inline"
            else:
                continue
            if key in checked:
                continue
            checked.add(key)
            unwind = c.call("cpp_evidence", scope="unwind", addr="0x" + head[1])
            assert unwind["recognized"], unwind
            if key == "cantunwind":
                assert unwind["model"] == "cantunwind" and "unwind_bytes" not in unwind
            else:
                assert unwind["model"] == "compact" and unwind["inline"] == (
                    key == "inline"
                )
                expected_bytes = bytes.fromhex(
                    " ".join(
                        re.findall(r"^  ((?:0x[0-9a-f]{2}\s*)+)", block, re.M)
                    ).replace("0x", "")
                )
                assert bytes.fromhex(unwind["unwind_bytes"]) == expected_bytes, (
                    unwind,
                    block,
                )
        assert {"cantunwind", "inline"} <= checked
        compact = c.call(
            "cpp_evidence", scope="unwind", addr=hex(nm["raise_case"] & ~1)
        )
        assert compact["model"] == "compact" and compact["personality_index"] in (0, 1)
        assert not c.call(
            "cpp_evidence", scope="unwind", addr=hex(nm["_ZTI10FirstError"])
        )["recognized"]
        table = c.call("cpp_evidence", scope="unwind", limit=1, count=2)
        assert table["unwind"] and table["next_start"].startswith("unwind:")
        second = c.call("cpp_evidence", start=table["next_start"], limit=1)
        assert (
            int(second["unwind"][0]["address"], 16)
            == int(table["unwind"][0]["address"], 16) + 8
        )
        transition = c.call("cpp_evidence", start="symbols:0xffffffff", count=1)
        assert transition["next_start"] == "unwind:0x0"

    with live_session(binary, load_exports=False) as c:
        verify(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        verify(c)
        fn = hex(nm["catch_case"] & ~1)
        row = c.call("cpp_evidence", scope="unwind", addr=fn)
        if "lsda" in row:
            c.python(f"import ida_bytes\nida_bytes.patch_byte({row['lsda']},0x7f)")
            damaged = c.call("cpp_evidence", scope="unwind", addr=fn)
            assert damaged["lsda_error"] and "call_sites" not in damaged
        c.python(
            f"import ida_bytes\nida_bytes.patch_dword({row['address']}+4,0x8f000000)"
        )
        assert not c.call("cpp_evidence", scope="unwind", addr=fn)["recognized"]


@pytest.mark.parametrize("personality", [0, 1, 2])
def test_arm_standard_descriptors(personality, tmp_path, monkeypatch):
    for key in (
        "CPP_WSL_DISTRO",
        "CPP_WSL_ARM32_GXX",
        "CPP_WSL_QEMU_ARM32",
        "CPP_WSL_ARM32_SYSROOT",
    ):
        if not os.environ.get(key):
            pytest.skip("set " + key)
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    cc = [
        *wsl,
        os.environ["CPP_WSL_ARM32_GXX"],
        "-march=armv7-a",
        "-mfpu=vfpv3-d16",
        "-mthumb",
        "-O1",
        "-fno-inline",
        "-fno-pie",
    ]
    src = run([*wsl, "wslpath", "-a", FIXTURES.as_posix()], tmp_path).strip()
    run(
        [
            *cc,
            "-Dmain=original_main",
            "-c",
            src + "/arm_exceptions.cpp",
            "-o",
            "cases.o",
        ],
        tmp_path,
    )
    run(
        [
            *cc,
            "-no-pie",
            f"-DPRINDEX={personality}",
            src + "/arm_compact.S",
            src + "/arm_compact_witness.cpp",
            "cases.o",
            "-o",
            "fixture",
        ],
        tmp_path,
    )
    output = run(
        [
            *wsl,
            os.environ["CPP_WSL_QEMU_ARM32"],
            "-L",
            os.environ["CPP_WSL_ARM32_SYSROOT"],
            "./fixture",
        ],
        tmp_path,
    )
    assert output.strip() == "7 13 29 1 2"
    nm = {
        name: int(addr, 16)
        for line in run(
            [*wsl, "nm", "--defined-only", "fixture"], tmp_path
        ).splitlines()
        if len(p := line.split()) == 3
        for addr, _, name in [p]
    }
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "scopes.i64"

    def verify(c):
        def query(name, **kwargs):
            row = c.call("cpp_evidence", scope="unwind", addr=hex(nm[name]), **kwargs)
            assert (
                row["model"] == "compact"
                and row["personality_index"] == personality
                and "scope_error" not in row
            ), row
            return row

        catches = query("compact_catch", limit=1)
        assert catches["scope_count"] == 2 and catches["next_offset"] == 1
        typed = catches["scopes"][0]
        assert typed["by_reference"] and typed["landing_pad"] == hex(
            nm["compact_typed_pad"]
        )
        assert typed["type_name"] == "FirstError" and typed["type_descriptor"] == hex(
            nm["_ZTI10FirstError"]
        )
        other = query("compact_catch", offset=1, limit=1)["scopes"][0]
        assert (
            other["kind"] == "catch_all"
            and not other["by_reference"]
            and other["landing_pad"] == hex(nm["compact_any_pad"])
        )
        assert typed["start"] == other["start"] == hex(nm["compact_catch"] + 4)
        assert typed["end"] == other["end"] == hex(nm["compact_catch"] + 12)
        cleanup = query("compact_cleanup")["scopes"][0]
        assert cleanup["kind"] == "cleanup" and cleanup["landing_pad"] == hex(
            nm["compact_cleanup_pad"]
        )
        spec = query("compact_spec")["scopes"][0]
        assert spec["kind"] == "exception_specification" and spec["type_count"] == 1
        assert spec["allowed_types"][0]["type_descriptor"] == typed["type_descriptor"]
        assert query("compact_barrier")["scopes"][0]["kind"] == "propagation_barrier"

    with live_session(tmp_path / "fixture", load_exports=False) as c:
        verify(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        verify(c)
        addr = hex(nm["compact_catch"])
        original = c.call("cpp_evidence", scope="unwind", addr=addr)
        # Flip the unused scope-kind combination in the first protected range.
        pos = int(original["extab"], 16) + 4 + (4 if personality == 2 else 2)
        c.python(
            f"import ida_bytes\nida_bytes.patch_byte({pos},ida_bytes.get_byte({pos})|1)"
        )
        broken = c.call("cpp_evidence", scope="unwind", addr=addr)
        assert broken["scope_error"] and "scopes" not in broken
