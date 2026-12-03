"""Cross-check compiler-generated static destruction registrations against the ELF and runtime."""

import os
from pathlib import Path

import pytest

from test_cpp_artifacts_gui import run
from test_decomp_scan_gui import FIXTURES, gui, save_and_verify


@pytest.mark.parametrize("stripped", [False, True])
@pytest.mark.parametrize("compiler", ["gcc", "gcc-arm", "clang-arm"])
def test_static_destructor_registration(compiler, stripped, tmp_path, monkeypatch):
    settings = ["IDA_GUI", "CPP_WSL_DISTRO"]
    arm = compiler.endswith("-arm")
    if arm:
        driver = "CPP_WSL_ARM32_GXX" if compiler == "gcc-arm" else "CPP_WSL_ARM32_CLANG"
        settings += [driver, "CPP_WSL_QEMU_ARM32", "CPP_WSL_ARM32_SYSROOT"]
    if stripped:
        settings.append("CPP_LLVM_BIN")
    for key in settings:
        if not os.environ.get(key):
            pytest.skip("set " + key)
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    src = run(
        [*wsl, "wslpath", "-a", (FIXTURES / "cpp_static_lifetime.cpp").as_posix()],
        tmp_path,
    ).strip()
    run(
        [
            *wsl,
            os.environ[driver] if arm else "g++",
            "-O1",
            "-fno-inline",
            "-no-pie",
            "-fno-pie",
            *(["-mthumb"] if arm else []),
            src,
            "-o",
            "fixture",
        ],
        tmp_path,
    )
    runner = (
        [os.environ["CPP_WSL_QEMU_ARM32"], "-L", os.environ["CPP_WSL_ARM32_SYSROOT"]]
        if arm
        else []
    )
    assert run([*wsl, *runner, "./fixture"], tmp_path).splitlines() == [
        "callback",
        "second",
        "first",
    ]
    symbols = {
        parts[2]: int(parts[0], 16)
        for line in run(
            [*wsl, "nm", "--defined-only", "fixture"], tmp_path
        ).splitlines()
        if len(parts := line.split()) == 3
    }
    if stripped:
        run(
            [
                Path(os.environ["CPP_LLVM_BIN"]) / "llvm-objcopy.exe",
                "--strip-all",
                "fixture",
            ],
            tmp_path,
        )
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "lifetime.i64"
    mask = ~1 if arm else -1

    def verify(client):
        callers = set()
        for func in ("first_static", "second_static"):
            function = hex(symbols[func] & mask)
            result = client.call("cpp_evidence", scope="function", addr=function)
            events = result["observations"]
            (registration,) = [e for e in events if e["kind"] == "atexit_registration"]
            assert registration["registration_api"] == (
                "aeabi_atexit" if compiler == "gcc-arm" else "cxa_atexit"
            ), registration
            # For this class the complete and base destructors share a body. Clang
            # ARM emits only D2. Require it to agree with D1 whenever both exist.
            destructor = symbols["_ZN7TrackedD2Ev"] & mask
            assert symbols.get("_ZN7TrackedD1Ev", destructor) & mask == destructor
            assert registration["callback"] == hex(destructor)
            assert registration["object_address"] == hex(
                symbols[f"_ZZ{len(func)}{func}E8instance"]
            )
            assert registration["dso_handle"] == hex(symbols["__dso_handle"])
            assert {"guard_acquire", "guard_release"} <= {e["kind"] for e in events}
            callers.add(function)
        cursor = 0
        actual = set()
        while cursor is not None:
            detail = client.call(
                "cpp_evidence",
                scope="symbols",
                addr=registration["target"],
                offset=cursor,
                limit=1,
            )
            assert detail["kind"] == "atexit_registration"
            actual.update(e["function"] for e in detail["code_references"])
            cursor = detail["next_offset"]
        assert callers <= actual
        indirect = client.call(
            "cpp_evidence",
            scope="function",
            addr=hex(symbols["register_selected"] & mask),
        )
        callbacks = [
            e
            for e in indirect["observations"]
            if e["kind"] == "exit_callback_registration"
        ]
        # The local atexit wrapper may lose its symbol when stripped. A dynamic
        # load from 'selected' never proves a fixed callback address.
        if not stripped:
            assert len(callbacks) == 1, indirect
        assert all("callback" not in e for e in callbacks)

    with gui(tmp_path / "fixture", load_exports=False) as client:
        verify(client)
        save_and_verify(client, saved)
    with gui(saved, load_exports=False) as client:
        verify(client)
