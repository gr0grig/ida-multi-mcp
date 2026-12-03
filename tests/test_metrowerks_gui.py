"""Cross-check CodeWarrior PowerPC EABI tables with a running compiler-built object."""

import os
from pathlib import Path
import shutil
import struct
import subprocess

import pytest

from cpp_recovery_checks import check_recovery
from test_cpp_artifacts_gui import run
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify

pytestmark = pytest.mark.skipif(
    not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI"
)


@pytest.mark.parametrize("stripped", [False, True])
def test_metrowerks_eabi(tmp_path, monkeypatch, stripped):
    for key in (
        "CPP_MWCCEPPC",
        "CPP_LLVM_BIN",
        "CPP_WSL_DISTRO",
        "CPP_WSL_QEMU_PPC",
    ):
        if not os.environ.get(key):
            pytest.skip("set " + key)
    compiler = Path(os.environ["CPP_MWCCEPPC"])
    llvm = Path(os.environ["CPP_LLVM_BIN"])
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    for file in ("corpus.h", "metrowerks.cpp", "ppc_witness.s"):
        shutil.copyfile(FIXTURES / file, tmp_path / file)
    run(
        [
            compiler,
            "-c",
            "-dialect",
            "c++",
            "-RTTI",
            "on",
            "-Cpp_exceptions",
            "off",
            "-sdata",
            "0",
            "-sdata2",
            "0",
            "-use_lmw_stmw",
            "on",
            "-O0",
            "metrowerks.cpp",
            "-o",
            "cw.o",
        ],
        tmp_path,
    )
    run(
        [
            *wsl,
            "clang",
            "-target",
            "powerpc-linux-gnu",
            "-c",
            "ppc_witness.s",
            "-o",
            "entry.o",
        ],
        tmp_path,
    )
    run(
        [
            llvm / "ld.lld.exe",
            "-m",
            "elf32ppc",
            "-e",
            "_start",
            "-o",
            "fixture",
            "entry.o",
            "cw.o",
        ],
        tmp_path,
    )
    native = struct.unpack(
        ">20I",
        subprocess.run(
            [*wsl, os.environ["CPP_WSL_QEMU_PPC"], "./fixture"],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            timeout=30,
        ).stdout,
    )
    symbols = {
        parts[2]: int(parts[0], 16)
        for line in run([llvm / "llvm-nm.exe", "fixture"], tmp_path).splitlines()
        if len(parts := line.split()) == 3
    }
    if stripped:
        run([llvm / "llvm-objcopy.exe", "--strip-all", "fixture"], tmp_path)
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "restored.i64"

    def verify(c):
        for i, name in enumerate(
            ("Gadget", "Gadget", "Diamond", "Bag<int>", "Repeated")
        ):
            table, offset, first = native[i * 3 : i * 3 + 3]
            row = c.call("cpp_evidence", addr=hex(table), scope="tables")
            assert (
                row.get("evidence") == "metrowerks_rtti"
                and row["class_name"] == "sample::" + name
            ), row
            assert (
                row["vfptr_offset"] == offset
                and int(row["slots"][0]["target"], 16) == first
            )
            assert int(row["first_slot"], 16) == table + 8
            bases = {b["name"]: b["offset"] for b in row["bases"]}
            if name == "Gadget":
                assert bases == {
                    "sample::Gadget": 0,
                    "sample::Left": 0,
                    "sample::Right": native[4],
                }
            if name == "Repeated":
                # This compiler omits the ambiguous Left from the complete object's
                # public base list. Each branch still has its own RTTI descriptor.
                assert bases == {
                    "sample::Repeated": 0,
                    "sample::FirstBranch": 0,
                    "sample::SecondBranch": offset,
                }
                if not stripped:
                    for branch in row["bases"][1:]:
                        detail = c.call(
                            "cpp_evidence",
                            addr=branch["type_descriptor"],
                            scope="symbols",
                        )
                        assert [
                            (b["name"], b["offset"]) for b in detail["bases"][1:]
                        ] == [("sample::Left", 0)]
            if name == "Diamond":
                assert bases == {
                    "sample::Diamond": 0,
                    "sample::Arm": native[15],
                    "sample::Other": native[16],
                    "sample::Shared": offset,
                }
            assert c.call("cpp_evidence", scope="tables", start=hex(table), count=1)[
                "tables"
            ][0]["address"] == hex(table)
        assert not c.call("cpp_evidence", addr=hex(symbols["handlers"]))["recognized"]

    with live_session(tmp_path / "fixture", load_exports=False) as c:
        verify(c)
        if not stripped:
            td = hex(symbols["__RTTI__Q26sample6Gadget"])
            assert (
                c.call("cpp_evidence", addr=td, scope="symbols")["class_name"]
                == "sample::Gadget"
            )
        check_recovery(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        verify(c)
        check_recovery(c, reopen=True)
        c.python(f"import ida_bytes\nida_bytes.patch_dword({native[0]},0xdeadbeef)")
        assert not c.call("cpp_evidence", addr=hex(native[0]), scope="tables")[
            "recognized"
        ]
