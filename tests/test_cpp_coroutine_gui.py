"""Compare coroutine entry groups with the two words of a running C++20 frame."""

import os

import pytest

from test_cpp_artifacts_gui import run
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify


@pytest.mark.skipif(not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI")
@pytest.mark.parametrize(
    "compiler", ["CPP_WSL_CLANG22", "CPP_WSL_GCC15", "CPP_WSL_GCC16"]
)
def test_coroutine_entries(compiler, tmp_path, monkeypatch):
    if not os.environ.get(compiler):
        pytest.skip("set " + compiler)
    wsl = ["wsl", "-d", os.environ.get("CPP_WSL_DISTRO", "Ubuntu"), "--exec"]
    src = run(
        [*wsl, "wslpath", "-a", (FIXTURES / "cpp_coroutine.cpp").as_posix()], tmp_path
    ).strip()
    run(
        [
            *wsl,
            os.environ[compiler],
            "-std=c++20",
            "-O2",
            "-fno-pie",
            "-no-pie",
            src,
            "-o",
            "fixture",
        ],
        tmp_path,
    )
    output = run([*wsl, "./fixture"], tmp_path)
    states = {
        tag: [0 if s == "(nil)" else int(s, 16) for s in slots]
        for tag, *slots in (line.split() for line in output.splitlines())
    }
    resume, destroy = states["suspended"]
    assert (
        resume and destroy and resume != destroy and states["completed"] == [0, destroy]
    )
    (ramp,) = [
        int(words[0], 16)
        for line in run([*wsl, "nm", "fixture"], tmp_path).splitlines()
        if len(words := line.split()) == 3 and words[-1] == "_Z8sequencei"
    ]
    entries = dict(ramp=hex(ramp), resume=hex(resume), destroy=hex(destroy))
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "coroutine.i64"
    snapshot = 0x30000000

    def verify(client):
        for role, ea in entries.items():
            row = client.call("cpp_evidence", addr=ea, scope="function")
            assert row["role"] == "coroutine_" + role, row
            assert entries.items() <= row["coroutine"].items()
            if role != "ramp":
                sym = client.call("cpp_evidence", addr=ea, scope="symbols")
                assert sym["kind"] == row["role"] and entries.items() <= sym.items()
                first = client.call("cpp_evidence", start=ea, scope="symbols", count=1)[
                    "symbols"
                ]
                assert (
                    first
                    and first[0]["address"] == ea
                    and first[0]["kind"] == row["role"]
                )
        other_resume, other_destroy = states["other"]
        other = client.call("cpp_evidence", addr=hex(other_destroy), scope="symbols")
        assert other["resume"] == hex(other_resume) and other["ramp"] != entries["ramp"]
        assert (
            client.call("cpp_evidence", addr=other["ramp"], scope="function")["role"]
            == "coroutine_ramp"
        )
        for i, state in enumerate(("suspended", "completed")):
            row = client.call("cpp_evidence", addr=hex(snapshot + i * 16))
            assert row["kind"] == "coroutine_frame" and row["done_if_suspended"] == (
                state == "completed"
            ), row
            assert entries.items() <= row.items()
            assert row["stored_resume"] == (
                entries["resume"] if state == "suspended" else None
            )

    with live_session(tmp_path / "fixture", load_exports=False) as client:
        blob = b"".join(
            v.to_bytes(8, "little")
            for state in ("suspended", "completed")
            for v in states[state]
        )
        client.python(
            f"import ida_bytes,ida_segment\nassert ida_segment.add_segm(0,{snapshot},{snapshot + 4096},'snapshots','DATA')\nida_bytes.put_bytes({snapshot},{blob!r})"
        )
        # An absent resume word in a partial dump is different from a stored zero.
        client.python(
            f"import ida_bytes\nida_bytes.put_bytes({snapshot + 40},{destroy.to_bytes(8, 'little')!r})"
        )
        assert (
            client.call("cpp_evidence", addr=hex(snapshot + 32)).get("kind")
            != "coroutine_frame"
        )
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        verify(client)
        client.python(
            f"import ida_bytes\nida_bytes.patch_qword({snapshot},{states['other'][0]})"
        )
        assert (
            client.call("cpp_evidence", addr=hex(snapshot)).get("kind")
            != "coroutine_frame"
        )
        client.python(
            f"import ida_name\nassert ida_name.set_name({resume},'plain_callback',ida_name.SN_CHECK)"
        )
        assert (
            client.call("cpp_evidence", addr=hex(snapshot + 16)).get("kind")
            != "coroutine_frame"
        )
        assert not client.call("cpp_evidence", addr=hex(destroy), scope="symbols")[
            "recognized"
        ]
