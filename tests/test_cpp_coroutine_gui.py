"""Compare coroutine entry groups with the two words of a running C++20 frame."""

import os

import pytest

from test_cpp_artifacts_gui import run
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify


pytestmark = pytest.mark.skipif(
    not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI"
)
COMPILERS = [
    "CPP_WSL_CLANG22",
    "CPP_WSL_CLANG23",
    "CPP_WSL_ICPX26",
    "CPP_WSL_ZIG017",
    "CPP_WSL_GCC15",
    "CPP_WSL_GCC16",
]


def build(compiler, tmp_path, pie=False, optimization="-O2", extra_flags=()):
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
            *(["-fcoroutines"] if compiler == "CPP_WSL_NVHPC26" else []),
            optimization,
            *(
                ["-gline-tables-only"]
                if compiler == "CPP_WSL_ZIG017" and optimization == "-Os"
                else []
            ),
            *extra_flags,
            *(["-fPIE", "-pie"] if pie else ["-fno-pie", "-no-pie"]),
            src,
            "-o",
            "fixture",
        ],
        tmp_path,
    )
    if compiler == "CPP_WSL_ZIG017" and optimization == "-O0":
        run([*wsl, "objcopy", "--strip-debug", "fixture"], tmp_path)
    output = run([*wsl, "./fixture"], tmp_path)
    states = {
        tag: [0 if s == "(nil)" else int(s, 16) for s in slots]
        for tag, *slots in (line.split() for line in output.splitlines())
    }
    symbols = {
        words[-1]: int(words[0], 16)
        for line in run([*wsl, "nm", "fixture"], tmp_path).splitlines()
        if len(words := line.split()) == 3
    }
    return wsl, states, symbols


@pytest.mark.parametrize("compiler", [*COMPILERS, "CPP_WSL_NVHPC26"])
def test_coroutine_entries(compiler, tmp_path, monkeypatch):
    _, states, symbols = build(compiler, tmp_path)
    resume, destroy = states["suspended"]
    assert (
        resume and destroy and resume != destroy and states["completed"] == [0, destroy]
    )
    ramp = symbols["_Z8sequencei"]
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


@pytest.mark.parametrize("compiler", COMPILERS)
@pytest.mark.parametrize("pie", [False, True], ids=["exec", "pie"])
@pytest.mark.parametrize("optimization", ["-O2", "-O3", "-Os"])
def test_stripped_coroutine(compiler, pie, optimization, tmp_path, monkeypatch):
    check_stripped_coroutine(compiler, pie, optimization, tmp_path, monkeypatch)


@pytest.mark.parametrize("pie", [False, True], ids=["exec", "pie"])
@pytest.mark.parametrize("optimization", ["-O2", "-O3"])
def test_nvhpc_stripped_coroutine(pie, optimization, tmp_path, monkeypatch):
    check_stripped_coroutine(
        "CPP_WSL_NVHPC26", pie, optimization, tmp_path, monkeypatch
    )


def check_stripped_coroutine(compiler, pie, optimization, tmp_path, monkeypatch):
    wsl, states, symbols = build(compiler, tmp_path, pie, optimization)
    bias = states["factory"][0] - symbols["_Z8sequencei"]
    assert bool(bias) == pie
    states = {
        name: [ea - bias if ea else 0 for ea in values]
        for name, values in states.items()
    }
    run([*wsl, "strip", "--strip-all", "-o", "stripped", "fixture"], tmp_path)
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    snapshot = 0x30000000
    saved = tmp_path / "stripped.i64"
    resume, destroy = states["suspended"]
    assert states["completed"] == [0, destroy]
    other_resume, other_destroy = states["other"]
    pairs = [
        states["suspended"],
        states["completed"],
        states["other"],
        states["callbacks"],
        [other_resume, destroy],
        [destroy, resume],
    ]
    blob = b"".join(v.to_bytes(8, "little") for pair in pairs for v in pair)

    def verify(client):
        def query(ea, scope):
            return client.call(
                "cpp_evidence", addr=hex(ea), scope=scope, include_candidates=True
            )

        groups = [
            (symbols["_Z8sequencei"], resume, destroy),
            (symbols["_ZN4jobs6Worker3runEi"], other_resume, other_destroy),
        ]
        for ramp, step, release in groups:
            expected = dict(ramp=hex(ramp), resume=hex(step), destroy=hex(release))
            for role, ea in (("ramp", ramp), ("resume", step), ("destroy", release)):
                row = query(ea, "function")
                assert row.get("role") == "coroutine_" + role + "_candidate", (
                    hex(ea),
                    row,
                )
                assert expected.items() <= row["coroutine"].items()
                details = row["coroutine"]
                assert details["evidence"] == "coroutine_instructions"
                if compiler.startswith("CPP_WSL_GCC"):
                    expected_destroy = (
                        "state_bit_and_sized_delete"
                        if optimization == "-O3"
                        else "state_bit_and_actor"
                    )
                elif compiler == "CPP_WSL_NVHPC26":
                    expected_destroy = "frame_self_pointer_delete"
                    assert (
                        16
                        <= details["self_pointer_offset"]
                        <= details["allocation_size"] - 8
                    )
                    assert 16 <= details["state_offset"] < details["allocation_size"]
                    assert (
                        ramp
                        <= int(details["allocation_call"], 16)
                        < int(details["resume_store"], 16)
                        < int(details["destroy_store"], 16)
                    )
                elif compiler == "CPP_WSL_ZIG017":
                    expected_destroy = "sized_delete_to_free"
                    assert details["allocation_evidence"] == "libcpp_malloc_retry"
                    call = int(details["allocation_call"], 16)
                    assert (
                        int(
                            client.python(
                                f"import idautils; print(idautils.DecodeInstruction({call}).ops[0].addr)"
                            )
                        )
                        == symbols["_Znwm"]
                    )
                else:
                    expected_destroy = "sized_delete"
                assert details["destroy_evidence"] == expected_destroy
        assert (
            not client.call("cpp_evidence", addr=hex(snapshot))
            .get("kind", "")
            .startswith("coroutine")
        )
        for idx, (step, release) in enumerate(pairs[:3]):
            row = query(snapshot + idx * 16, "auto")
            assert row.get("kind") == "coroutine_frame_candidate", row
            assert row["done_if_suspended"] == (step == 0)
            assert row["stored_resume"] == (hex(step) if step else None)
            assert row["destroy"] == hex(release)
            expected = groups[int(idx == 2)]
            assert row["ramp"] == hex(expected[0]) and row["resume"] == hex(expected[1])
        for idx in (3, 4, 5, 6):
            assert (
                query(snapshot + idx * 16, "auto").get("kind")
                != "coroutine_frame_candidate"
            )
        for ea in [symbols["_Z16ordinary_factoryv"], *states["callbacks"]]:
            assert not (query(ea, "function").get("role") or "").startswith("coroutine")
        return int(query(resume, "function")["coroutine"]["completion_store"], 16)

    with live_session(tmp_path / "stripped", load_exports=False) as client:
        client.python(
            f"import ida_bytes,ida_segment\nassert ida_segment.add_segm(0,{snapshot},{snapshot + 4096},'snapshots','DATA')\nida_bytes.put_bytes({snapshot},{blob!r})\nida_bytes.put_bytes({snapshot + 104},{destroy.to_bytes(8, 'little')!r})"
        )
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        store = verify(client)
        # Break an independently required part of the destroy evidence.
        if compiler == "CPP_WSL_NVHPC26":
            row = client.call(
                "cpp_evidence", addr=hex(snapshot), include_candidates=True
            )
            # Damage each input independently, including each return path.
            allocation = int(row["allocation_call"], 16)
            header_end = int(row["destroy_store"], 16)
            displacement_sites = [(int(addr, 16), 1) for addr in row["return_loads"]]
            for insn in (allocation, header_end):
                following = int(
                    client.python(
                        f"import idautils; print({insn}+idautils.DecodeInstruction({insn}).size)"
                    )
                )
                displacement_sites.append((following, 0))
                if insn == allocation:
                    spill_prefix = following
            # REX.X changes [rsp+disp] to [rsp+r12+disp].
            operands = [spill_prefix, int(row["destroy_call"], 16) + 1]
            for site, index in displacement_sites:
                offset = int(
                    client.python(
                        f"import idautils; print(idautils.DecodeInstruction({site}).ops[{index}].offb)"
                    )
                )
                assert offset > 0
                operands.append(site + offset)
        elif compiler == "CPP_WSL_ZIG017":
            # The first allocation normalization and the destroy size are independent evidence.
            operands = []
            for entry, mnemonic in ((symbols["_Znwm"], "cmp"), (destroy, "mov")):
                site = int(
                    client.python(
                        f"import ida_ua,idautils\nprint(next(i.ea+i.ops[1].offb for ea in idautils.FuncItems({entry}) "
                        f"if (i:=idautils.DecodeInstruction(ea)).get_canon_mnem() == {mnemonic!r} "
                        "and i.ops[1].type == ida_ua.o_imm and i.ops[1].offb))"
                    )
                )
                operands.append(site)
        else:
            operand = int(
                client.python(
                    f"import ida_ua,idautils\ni=idautils.DecodeInstruction({destroy})\n"
                    "if i.ops[1].type != ida_ua.o_imm: i=idautils.DecodeInstruction(i.ea+i.size)\n"
                    "assert i.ops[1].type == ida_ua.o_imm and i.ops[1].offb\nprint(i.ea+i.ops[1].offb)"
                )
            )
            operands = [operand]
        for operand in operands:
            client.python(
                f"import ida_bytes\nida_bytes.patch_byte({operand},ida_bytes.get_byte({operand})^2)"
            )
            assert (
                client.call(
                    "cpp_evidence", addr=hex(snapshot), include_candidates=True
                ).get("kind")
                != "coroutine_frame_candidate"
            )
            client.python(f"import ida_bytes\nida_bytes.revert_byte({operand})")
            assert (
                client.call(
                    "cpp_evidence", addr=hex(snapshot), include_candidates=True
                ).get("kind")
                == "coroutine_frame_candidate"
            )
        # Redirect the store from [rdi] to [rsi]. This also covers GCC -Os,
        # which clears a register and stores it in the frame.
        client.python(
            f"import ida_bytes,idautils\ni=idautils.DecodeInstruction({store})\nassert i.ops[0].reg == 7 and ida_bytes.get_byte({store}+2) & 0xC7 == 7\nida_bytes.patch_byte({store}+2,ida_bytes.get_byte({store}+2)-1)"
        )
        for ea, scope in (
            (snapshot, "auto"),
            (snapshot + 16, "auto"),
            (resume, "function"),
        ):
            row = client.call(
                "cpp_evidence", addr=hex(ea), scope=scope, include_candidates=True
            )
            assert not (row.get("kind") or row.get("role") or "").startswith(
                "coroutine"
            )


@pytest.mark.parametrize(
    "compiler",
    ["CPP_WSL_CLANG22", "CPP_WSL_CLANG23", "CPP_WSL_ICPX26", "CPP_WSL_ZIG017"],
)
def test_coroutine_auxiliary_entries(compiler, tmp_path, monkeypatch):
    _, states, symbols = build(
        compiler, tmp_path, optimization="-O0", extra_flags=["-DCORO_SECOND_AWAIT"]
    )
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "registry.json"))
    saved = tmp_path / "wrappers.i64"

    def verify(client):
        for stem, state in (
            ("_Z8sequencei", "suspended"),
            ("_ZN4jobs6Worker3runEi", "other"),
        ):
            resume, destroy = states[state]
            assert (
                resume == symbols[stem + ".resume"]
                and destroy == symbols[stem + ".destroy"]
            )
            names = [
                "cleanup",
                "__await_suspend_wrapper__init",
                "__await_suspend_wrapper__await",
                "__await_suspend_wrapper__final",
            ]
            if state == "suspended":
                names.append("__await_suspend_wrapper__await2")
            for suffix in names:
                ea = hex(symbols[stem + "." + suffix])
                expected = (
                    "coroutine_cleanup"
                    if suffix == "cleanup"
                    else "coroutine_await_suspend_wrapper"
                )
                sym = client.call("cpp_evidence", addr=ea, scope="symbols")
                assert (
                    sym.get("kind") == expected
                    and sym["evidence"] == "coroutine_helper_reference"
                ), sym
                assert (
                    sym["ramp"] == hex(symbols[stem])
                    and sym["resume"] == hex(resume)
                    and sym["destroy"] == hex(destroy)
                )
                ref = int(sym["reference_ea"], 16)
                owner = int(sym["referencing_entry"], 16)
                assert owner in (symbols[stem], resume, destroy)
                assert (
                    int(
                        client.python(
                            f"import ida_funcs\nprint(ida_funcs.get_func({ref}).start_ea)"
                        )
                    )
                    == owner
                )
                if suffix == "cleanup":
                    assert sym["cleanup"] == ea and owner == symbols[stem]
                else:
                    assert sym["suspend_phase"] == suffix.split("__")[-1].rstrip(
                        "0123456789"
                    )
                assert (
                    client.call("cpp_evidence", addr=ea, scope="function")["role"]
                    == expected
                )
                assert (
                    client.call("cpp_evidence", scope="symbols", start=ea, count=1)[
                        "symbols"
                    ][0]["kind"]
                    == expected
                )

    with live_session(tmp_path / "fixture", load_exports=False) as client:
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        verify(client)
        # Borrow the other coroutine's real symbol name. The references still
        # lead only to the original owner, so both helper kinds must be rejected.
        for suffix in (".cleanup", ".__await_suspend_wrapper__await"):
            first = symbols["_Z8sequencei" + suffix]
            other_name = "_ZN4jobs6Worker3runEi" + suffix
            other = symbols[other_name]
            client.python(
                f"import ida_name\nassert ida_name.set_name({other},'')\nassert ida_name.set_name({first},{other_name!r},ida_name.SN_CHECK)"
            )
            assert not client.call("cpp_evidence", addr=hex(first), scope="symbols")[
                "recognized"
            ]
