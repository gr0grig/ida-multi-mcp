"""Cross-check Windows coroutine addresses against executed code and a linker map."""

import os
from pathlib import Path
import re
import subprocess

import pytest

from test_cpp_artifacts_gui import run
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify


pytestmark = pytest.mark.skipif(
    not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI"
)


def build(compiler, arch, directory, fold=False):
    if not os.environ.get("MSVC_X86_BIN"):
        pytest.skip("set MSVC_X86_BIN to the modern Visual C++ tools")
    vc = next(p for p in Path(os.environ["MSVC_X86_BIN"]).parents if p.name == "VC")
    setup = (
        vc / "Auxiliary/Build" / ("vcvars64.bat" if arch == "x64" else "vcvars32.bat")
    )
    key_compiler = "CPP_" + compiler.replace("-", "_").upper()
    if compiler != "msvc" and not os.environ.get(key_compiler):
        pytest.skip(f"set {key_compiler} to clang-cl.exe")
    # Keep vcvars and its environment in a private child. Pass the fixture as
    # a subprocess argument so a checkout path may contain spaces.
    output = subprocess.check_output(
        f'"{os.environ["COMSPEC"]}" /d /s /c "call "{setup}" >nul && set"',
        cwd=directory,
        text=True,
        errors="replace",
    )
    env = os.environ.copy()
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.upper() in ("PATH", "LIB", "INCLUDE", "LIBPATH"):
            env[key.upper()] = value
    if compiler == "msvc":
        driver = [str(Path(os.environ["MSVC_X86_BIN"]).parent / arch / "cl.exe")]
    else:
        target = "x86_64" if arch == "x64" else "i686"
        driver = [
            os.environ[key_compiler],
            "--target=" + target + "-pc-windows-msvc",
            "-fuse-ld=link",
        ]
    run(
        [
            *driver,
            "/nologo",
            "/std:c++20",
            "/EHsc",
            "/O2",
            "/MD",
            "/Zi",
            *(["/Gy", "/DCORO_FOLD_FIXTURE"] if fold else []),
            str(FIXTURES / "cpp_coroutine.cpp"),
            "/Fefixture.exe",
            "/link",
            "/debug:full",
            "/opt:ref",
            "/opt:icf",
            "/dynamicbase",
            "/map:fixture.map",
        ],
        directory,
        env=env,
    )
    exe = directory / "fixture.exe"
    states = {
        tag: [int(v, 16) for v in values]
        for tag, *values in map(str.split, run([str(exe)], directory).splitlines())
    }
    text = (directory / "fixture.map").read_text()
    entries = dict(
        (name, int(address, 16))
        for name, address in re.findall(
            r"^\s*[0-9A-Fa-f]+:[0-9A-Fa-f]+\s+(\?\S+)\s+([0-9A-Fa-f]+)\s", text, re.M
        )
    )
    (ramp,) = [
        ea
        for name, ea in entries.items()
        if name.startswith("?sequence@@") and name.endswith("@Z")
    ]
    (other,) = [
        ea
        for name, ea in entries.items()
        if name.startswith("?run@Worker@jobs@@") and name.endswith("@Z")
    ]
    bias = states["factory"][0] - ramp
    states = {k: [v - bias if v else 0 for v in values] for k, values in states.items()}
    return exe, ramp, other, states


CLANG_TARGETS = [("clang-cl", "x86"), ("clang-cl", "x64"), ("clang-cl23", "x64")]


def test_clang23_i686_coroutine_capability(tmp_path):
    compiler = os.environ.get("CPP_CLANG_CL23")
    if not compiler:
        pytest.skip("set CPP_CLANG_CL23 to clang-cl 23.1.6")
    # LLVM 23 withdrew the feature macro for this ABI. If that changes,
    # exercise the native coroutine fixture with the newly supported toolchain.
    macros = run(
        [
            compiler,
            "--target=i686-pc-windows-msvc",
            "/std:c++20",
            "/TP",
            "/clang:-dM",
            "/E",
            "-",
        ],
        tmp_path,
        input="",
    )
    assert "#define _MSVC_LANG 202002L" in macros
    assert "#define __cpp_impl_coroutine " not in macros


@pytest.mark.parametrize(
    "compiler,arch", [("msvc", "x86"), ("msvc", "x64"), *CLANG_TARGETS]
)
def test_pe_coroutines(compiler, arch, tmp_path, monkeypatch):
    exe, ramp, other, states = build(compiler, arch, tmp_path)
    width = 8 if arch == "x64" else 4
    resume, destroy = states["suspended"]
    assert states["completed"] == [0, destroy]
    pairs = [
        states["suspended"],
        states["completed"],
        states["other"],
        states["callbacks"],
        [states["other"][0], destroy],
        [destroy, resume],
    ]
    snapshot = 0x30000000
    blob = b"".join(v.to_bytes(width, "little") for pair in pairs for v in pair)
    saved = tmp_path / "reopened.i64"
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "registry.json"))
    monkeypatch.setenv("_NT_SYMBOL_PATH", str(tmp_path))

    def verify(client):
        for factory, pair in ((ramp, states["suspended"]), (other, states["other"])):
            group = dict(ramp=hex(factory), resume=hex(pair[0]), destroy=hex(pair[1]))
            for role, ea in group.items():
                row = client.call("cpp_evidence", addr=ea, scope="function")
                assert row.get("role") == "coroutine_" + role, row
                info = row["coroutine"]
                assert group.items() <= info.items() and info["frame_type"]
                assert info["evidence"] == "pdb_coroutine_header_stores"
                sym = client.call("cpp_evidence", addr=ea, scope="symbols")
                assert group.items() <= sym.items() and sym["kind"] == row["role"]
                if role == "ramp" or compiler == "msvc":
                    page = client.call(
                        "cpp_evidence", scope="symbols", start=ea, count=1
                    )
                    assert page["symbols"][0]["kind"] == row["role"]
        for i, pair in enumerate(pairs):
            row = client.call("cpp_evidence", addr=hex(snapshot + 2 * width * i))
            if i >= 3:
                assert row.get("kind") != "coroutine_frame", row
                continue
            assert row["kind"] == "coroutine_frame" and row["done_if_suspended"] == (
                i == 1
            )
            assert row["stored_resume"] == (hex(pair[0]) if pair[0] else None)
            assert row["ramp"] == hex(other if i == 2 else ramp)
        assert (
            client.call("cpp_evidence", addr=hex(snapshot + len(blob))).get("kind")
            != "coroutine_frame"
        )
        for ea in states["callbacks"]:
            assert not (
                client.call("cpp_evidence", addr=hex(ea), scope="function").get("role")
                or ""
            ).startswith("coroutine")

    with live_session(exe, load_exports=False) as client:
        client.python(
            f"import ida_bytes,ida_segment\nassert ida_segment.add_segm(0,{snapshot},{snapshot + 4096},'snapshots','DATA')\nida_bytes.put_bytes({snapshot},{blob!r})\nida_bytes.put_bytes({snapshot + len(blob) + width},{destroy.to_bytes(width, 'little')!r})"
        )
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        verify(client)
        row = client.call("cpp_evidence", addr=hex(destroy), scope="symbols")
        store = int(row["destroy_store"], 16)
        # Direct the destroy store into slot zero while preserving both PDB names.
        client.python(
            f"import ida_bytes,idautils\ni=idautils.DecodeInstruction({store})\nop=i.ops[0]\nassert op.offb and ida_bytes.get_byte({store}+op.offb)=={width}\nida_bytes.patch_byte({store}+op.offb,0)"
        )
        assert (
            client.call("cpp_evidence", addr=hex(snapshot + 2 * width)).get("kind")
            != "coroutine_frame"
        )
        assert not client.call("cpp_evidence", addr=hex(destroy), scope="symbols")[
            "recognized"
        ]

        # Restoring the store restores the group. Removing the imported frame
        # type then tests that the names and stores alone cannot identify it.
        client.python(
            f"import ida_bytes,idautils\nop=idautils.DecodeInstruction({store}).ops[0]\nida_bytes.revert_byte({store}+op.offb)"
        )
        assert (
            client.call("cpp_evidence", addr=hex(snapshot))["kind"] == "coroutine_frame"
        )
        client.python(
            f"import ida_typeinf\nt=ida_typeinf.tinfo_t()\nassert t.get_named_type(None,{row['frame_type']!r})\nassert ida_typeinf.del_numbered_type(ida_typeinf.get_idati(),t.get_ordinal())"
        )
        assert (
            client.call("cpp_evidence", addr=hex(snapshot)).get("kind")
            != "coroutine_frame"
        )


@pytest.mark.parametrize("compiler,arch", CLANG_TARGETS)
def test_folded_destroy(compiler, arch, tmp_path, monkeypatch):
    exe, ramp, _, states = build(compiler, arch, tmp_path, fold=True)
    width = 8 if arch == "x64" else 4
    first, destroy = states["suspended"]
    second, same = states["twin"]
    assert first != second and destroy == same
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "registry.json"))
    monkeypatch.setenv("_NT_SYMBOL_PATH", str(tmp_path))
    snapshot = 0x30000000
    blob = b"".join(
        v.to_bytes(width, "little")
        for v in (first, destroy, second, destroy, 0, destroy)
    )
    saved = tmp_path / "shared.i64"

    def verify(client):
        row = client.call("cpp_evidence", addr=hex(destroy), scope="function")[
            "coroutine"
        ]
        assert row["kind"] == "coroutine_destroy" and row["group_count"] == 2
        expected = {g["resume"]: g["ramp"] for g in row["groups"]}
        assert set(expected) == {hex(first), hex(second)} and expected[
            hex(first)
        ] == hex(ramp)
        for i, resume in enumerate((first, second, 0)):
            row = client.call("cpp_evidence", addr=hex(snapshot + 2 * i * width))
            assert row["kind"] == "coroutine_frame" and row["destroy"] == hex(destroy)
            if resume:
                assert (
                    row["ramp"] == expected[hex(resume)]
                    and not row["done_if_suspended"]
                )
            else:
                assert row["done_if_suspended"] and "ramp" not in row
                assert {g["resume"]: g["ramp"] for g in row["groups"]} == expected

    with live_session(exe, load_exports=False) as client:
        client.python(
            f"import ida_bytes,ida_segment\nassert ida_segment.add_segm(0,{snapshot},{snapshot + 4096},'snapshots','DATA')\nida_bytes.put_bytes({snapshot},{blob!r})"
        )
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        verify(client)
