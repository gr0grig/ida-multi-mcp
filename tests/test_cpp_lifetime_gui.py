"""Check static destruction and throw arguments against ELF symbols and live C++ programs."""

import os
import re
from pathlib import Path

import pytest

from test_cpp_artifacts_gui import (
    ANDROID_TARGETS,
    compile_android,
    compile_open64_object,
    run,
)
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify

pytestmark = pytest.mark.skipif(
    not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI"
)


def compile_elf(compiler, stripped, tmp_path, source, runtime_args=()):
    if compiler.startswith("android-"):
        case = compiler + "-elf" + ("-stripped" if stripped else "")
        output, symbols = compile_android(
            case, tmp_path, FIXTURES / source, symbols=True
        )
        return symbols, output.splitlines()
    settings = ["CPP_WSL_DISTRO"]
    arm = compiler.endswith("-arm")
    if arm:
        driver = "CPP_WSL_ARM32_GXX" if compiler == "gcc-arm" else "CPP_WSL_ARM32_CLANG"
        settings += [driver, "CPP_WSL_QEMU_ARM32", "CPP_WSL_ARM32_SYSROOT"]
    open64 = {"open64": "CPP_WSL_OPEN64", "open64-424": "CPP_WSL_OPEN64_424"}.get(
        compiler
    )
    if open64:
        settings.append(open64)
    if compiler in (
        "clang35",
        "clang22",
        "clang23",
        "icpx26",
        "zig017",
        "nvhpc26",
        "gcc15",
        "gcc16",
    ):
        settings.append("CPP_WSL_" + compiler.upper())
    if stripped:
        settings.append("CPP_LLVM_BIN")
    for key in settings:
        if not os.environ.get(key):
            pytest.skip("set " + key)
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    src = run(
        [*wsl, "wslpath", "-a", (FIXTURES / source).as_posix()],
        tmp_path,
    ).strip()
    if open64:
        compile_open64_object(wsl, open64, FIXTURES / source, "-m64", tmp_path)
        run([*wsl, "g++", "-no-pie", "fixture.o", "-o", "fixture"], tmp_path)
    elif compiler == "clang35":
        # Jessie supplies the frontend and C++ headers. Use the same host linker as the layout tests.
        run(
            [
                *wsl,
                os.environ["CPP_WSL_CLANG35"],
                "-O1",
                "-fno-inline",
                "-fno-pie",
                "-c",
                src,
                "-o",
                "fixture.o",
            ],
            tmp_path,
        )
        run([*wsl, "g++", "-no-pie", "fixture.o", "-o", "fixture"], tmp_path)
    else:
        driver_path = "clang++" if compiler == "clang" else "g++"
        if arm:
            driver_path = os.environ[driver]
        elif compiler in (
            "clang22",
            "clang23",
            "icpx26",
            "nvhpc26",
            "zig017",
            "gcc15",
            "gcc16",
        ):
            driver_path = os.environ["CPP_WSL_" + compiler.upper()]
        run(
            [
                *wsl,
                driver_path,
                "-O1",
                "-Mnoautoinline" if compiler == "nvhpc26" else "-fno-inline",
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
    output = run([*wsl, *runner, "./fixture", *runtime_args], tmp_path).splitlines()
    symbols = {
        parts[2].split("@", 1)[0]: int(parts[0], 16)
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
    return symbols, output


@pytest.mark.parametrize("stripped", [False, True])
@pytest.mark.parametrize(
    "compiler",
    [
        "gcc",
        "gcc15",
        "gcc16",
        "clang22",
        "clang23",
        "icpx26",
        "nvhpc26",
        "zig017",
        *("android-" + arch for arch in ANDROID_TARGETS),
        "clang35",
        "open64",
        "open64-424",
        "gcc-arm",
        "clang-arm",
    ],
)
def test_static_destructor_registration(compiler, stripped, tmp_path, monkeypatch):
    arm = compiler.endswith(("-arm", "-thumb"))
    symbols, output = compile_elf(
        compiler, stripped, tmp_path, "cpp_static_lifetime.cpp"
    )
    assert output == [
        "callback",
        "second",
        "first",
    ]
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
            # Static objects use the complete destructor. NVIDIA emits separate D1
            # and D2 entries. Clang ARM exposes only the shared D2 symbol.
            destructor = (
                symbols.get("_ZN7TrackedD1Ev", symbols.get("_ZN7TrackedD2Ev")) & mask
            )
            if compiler != "nvhpc26":
                assert symbols.get("_ZN7TrackedD2Ev", destructor) & mask == destructor
            local = f"_ZZ{len(func)}{func}E8instance"
            instances = [
                addr
                for name, addr in symbols.items()
                if name == local
                or (name.startswith(local + "_") and name[len(local) + 1 :].isdigit())
            ]
            (instance,) = map(hex, instances)
            if compiler.startswith("open64"):
                wrapper = "__tcf_0" if func == "first_static" else "__tcf_1"
                assert registration["callback"] == hex(symbols[wrapper])
                assert registration["object_address"] is None
                assert registration["callback_callee"] == hex(destructor)
                assert registration["callback_object"] == instance
            else:
                assert registration["callback"] == hex(destructor)
                assert registration["object_address"] == instance
            assert registration["dso_handle"] == hex(symbols["__dso_handle"])
            assert {"guard_acquire", "guard_release"} <= {e["kind"] for e in events}
            if compiler == "zig017" and stripped:
                for e in events:
                    if e["kind"] in ("guard_acquire", "guard_release"):
                        assert e["runtime_evidence"] == "libcpp_guard_byte_and_pthread"
                        assert e["runtime_api"] == "__cxa_" + e["kind"]
                        assert e["target"] == hex(symbols[e["runtime_api"]])
                        assert e["guard_address"] == hex(
                            symbols[f"_ZGVZ{len(func)}{func}E8instance"]
                        )
                        row = client.call(
                            "cpp_evidence", addr=e["target"], scope="symbols"
                        )
                        assert (
                            row["kind"] == e["kind"]
                            and row["diagnostic_string"] == e["diagnostic_string"]
                        )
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
        return registration

    with live_session(tmp_path / "fixture", load_exports=False) as client:
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        registration = verify(client)
        if compiler == "zig017" and stripped:
            target = hex(symbols["__cxa_guard_release"])
            detail = client.call("cpp_evidence", addr=target, scope="symbols")
            site = int(detail["diagnostic_string"], 16)
            client.python(f"import ida_bytes; ida_bytes.patch_byte({site},0)")
            assert not client.call("cpp_evidence", addr=target, scope="symbols")[
                "recognized"
            ]
            events = client.call(
                "cpp_evidence", addr=hex(symbols["first_static"]), scope="function"
            )["observations"]
            assert "guard_acquire" in {
                e["kind"] for e in events
            } and "guard_release" not in {e["kind"] for e in events}
        if compiler.startswith("android-") and stripped:
            target = hex(symbols["__cxa_atexit"] & mask)
            detail = client.call("cpp_evidence", addr=target, scope="symbols")
            assert (
                detail["runtime_evidence"] == "android_ndk_runtime_match"
                and detail["reference_runtime"] == "Android NDK r30"
            )
            assert detail["address"] == registration["target"]
            owner = int(detail["android_ident_note"], 16) + 12
            client.python(
                f"import ida_bytes;assert ida_bytes.get_byte({owner})==ord('A');ida_bytes.patch_byte({owner},0)"
            )
            assert not client.call("cpp_evidence", addr=target, scope="symbols")[
                "recognized"
            ]
            client.python(f"import ida_bytes;ida_bytes.patch_byte({owner},ord('A'))")
            assert client.call("cpp_evidence", addr=target, scope="symbols")[
                "recognized"
            ]
            # Offset eight is outside the prefix and every relocation in these four helpers.
            site = int(target, 16) + 8
            client.python(
                f"import ida_bytes;ida_bytes.patch_byte({site}, ida_bytes.get_byte({site}) ^ 1)"
            )
            assert not client.call("cpp_evidence", addr=target, scope="symbols")[
                "recognized"
            ]
            events = client.call(
                "cpp_evidence",
                addr=hex(symbols["first_static"] & mask),
                scope="function",
            )["observations"]
            assert "guard_release" in {e["kind"] for e in events}
            assert all(e["kind"] != "atexit_registration" for e in events)
        if compiler.startswith("open64") and stripped:
            callsite = int(registration["callback_callsite"], 16)
            client.python(f"""import ida_bytes
load = ida_bytes.prev_head({callsite}, {int(registration["callback"], 16)})
assert ida_bytes.get_bytes(load, 3) == bytes.fromhex("48 c7 c7")
ida_bytes.patch_byte(load + 2, 0xc6)  # Write RSI instead of the first argument in RDI.""")
            result = client.call(
                "cpp_evidence", scope="function", addr=hex(symbols["second_static"])
            )
            (updated,) = [
                e for e in result["observations"] if e["kind"] == "atexit_registration"
            ]
            assert updated["callback"] == registration["callback"]
            assert "callback_callee" not in updated and "callback_object" not in updated


@pytest.mark.parametrize("stripped", [False, True])
@pytest.mark.parametrize(
    "compiler",
    [
        "gcc",
        "gcc15",
        "gcc16",
        "clang",
        "clang22",
        "clang23",
        "icpx26",
        "nvhpc26",
        "zig017",
        *("android-" + arch for arch in ANDROID_TARGETS),
        "clang35",
        "open64",
        "open64-424",
        "gcc-arm",
        "clang-arm",
    ],
)
def test_itanium_throw_arguments(compiler, stripped, tmp_path, monkeypatch):
    # The NVIDIA host build terminates at the direct ABI call. Its ordinary
    # throw/catch paths run, and the original dynamic call site remains in the ELF.
    language_only = compiler == "nvhpc26"
    symbols, output = compile_elf(
        compiler,
        stripped,
        tmp_path,
        "itanium_throw.cpp",
        runtime_args=("--language-throws",) if language_only else (),
    )
    assert output == (["31 43 11 17 1"] if language_only else ["31 43 11 17 1 53"])
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    mask = ~1 if compiler.endswith(("-arm", "-thumb")) else -1
    saved = tmp_path / "throw.i64"

    def verify(client):
        def throws(name):
            function = client.call(
                "cpp_evidence", scope="function", addr=hex(symbols[name] & mask)
            )
            return [r for r in function["observations"] if r["kind"] == "throw"]

        (obj,) = throws("raise_object")
        if compiler == "zig017" and stripped:
            assert obj["target"] == hex(symbols["__cxa_throw"])
            assert obj["runtime_evidence"] == "libcpp_primary_exception"
            assert obj["primary_initializer"] == hex(
                symbols["__cxa_init_primary_exception"]
            )
            detail = client.call("cpp_evidence", addr=obj["target"], scope="symbols")
            assert (
                detail["kind"] == "throw"
                and detail["exception_class_load"] == obj["exception_class_load"]
            )
        assert obj["type_name"] == "Error" and obj["type_evidence"] == "type_info", obj
        assert obj["type_descriptor"] == hex(symbols["_ZTI5Error"])
        assert int(obj["destructor"], 16) in {
            addr & mask
            for name, addr in symbols.items()
            if name in ("_ZN5ErrorD1Ev", "_ZN5ErrorD2Ev")
        }
        (number,) = throws("raise_number")
        assert number["type_name"] == "int" and number["destructor"] is None, number
        assert number["type_descriptor"] == hex(symbols["_ZTIi"])
        choices = throws("raise_choice")
        assert choices
        if len(choices) == 1:
            # One machine call serves both live branches. Its local has no fixed type.
            assert "type_descriptor" not in choices[0], choices
            assert {r["type_descriptor"] for r in choices[0]["type_candidates"]} == {
                hex(symbols["_ZTI1A"]),
                hex(symbols["_ZTI1B"]),
            }
        else:
            assert {r["type_descriptor"] for r in choices} == {
                hex(symbols["_ZTI1A"]),
                hex(symbols["_ZTI1B"]),
            }
        assert all(r["destructor"] is None for r in choices)
        (dynamic,) = throws("raise_dynamic")
        assert {"type_descriptor", "type_candidates", "destructor"}.isdisjoint(
            dynamic
        ), dynamic

    with live_session(tmp_path / "fixture", load_exports=False) as client:
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        verify(client)
        if compiler.startswith("android-") and stripped:
            detail = client.call(
                "cpp_evidence", addr=hex(symbols["__cxa_throw"] & mask), scope="symbols"
            )
            assert detail["kind"] == "throw"
            initializer = symbols["__cxa_init_primary_exception"] & mask
            assert detail["primary_initializer"] == hex(initializer)
            if compiler == "android-thumb":
                ea = symbols["raise_number"] & mask
                row = client.call("cpp_evidence", addr=hex(ea), scope="function")
                assert row["function_bounds_evidence"] == "called_thumb_throw_paths"
                assert not client.call(
                    "cpp_evidence", addr=hex(ea + 2), scope="function"
                )["recognized"]
                call = int(row["observations"][0]["ea"], 16)
                client.python(f"""import idautils,ida_ua,ida_bytes
loads = [idautils.DecodeInstruction(x) for x in idautils.Heads({ea},{call})]
literal, = [i.ops[1].addr for i in loads if i.get_canon_mnem() == "LDR" and i.ops[0].reg == 1 and i.ops[1].type == ida_ua.o_mem]
ida_bytes.patch_dword(literal,0x50000000)""")
                (damaged,) = client.call(
                    "cpp_evidence", addr=hex(ea), scope="function"
                )["observations"]
                assert (
                    damaged["kind"] == "throw"
                    and "type_descriptor" not in damaged
                    and "type_name" not in damaged
                )
            if detail["runtime_evidence"] == "android_ndk_runtime_match":
                site = initializer + 8
                client.python(
                    f"import ida_bytes;ida_bytes.patch_byte({site},ida_bytes.get_byte({site}) ^ 1)"
                )
                assert not client.call(
                    "cpp_evidence", addr=detail["address"], scope="symbols"
                )["recognized"]
        if compiler == "zig017" and stripped:
            target = hex(symbols["__cxa_throw"])
            detail = client.call("cpp_evidence", addr=target, scope="symbols")
            insn = int(detail["exception_class_load"], 16)
            site = int(
                client.python(
                    f"import idautils; print({insn}+idautils.DecodeInstruction({insn}).ops[1].offb)"
                )
            )
            client.python(
                f"import ida_bytes; ida_bytes.patch_byte({site},ida_bytes.get_byte({site})^1)"
            )
            assert not client.call("cpp_evidence", addr=target, scope="symbols")[
                "recognized"
            ]
            events = client.call(
                "cpp_evidence", addr=hex(symbols["raise_object"]), scope="function"
            )["observations"]
            assert all(e["kind"] != "throw" for e in events)


@pytest.mark.parametrize("target", ["i686", "x86_64"])
@pytest.mark.parametrize("stripped", [False, True])
@pytest.mark.parametrize("static", [False, True], ids=["dll", "static"])
def test_mingw_throw_types(target, stripped, static, tmp_path, monkeypatch):
    setting = os.environ.get("CPP_LLVM_MINGW_BIN")
    if not setting:
        pytest.skip("set CPP_LLVM_MINGW_BIN")
    bindir = Path(setting)
    prefix = target + "-w64-mingw32"
    width = 4 if target == "i686" else 8
    binary = tmp_path / "throw.exe"
    run(
        [
            bindir / (prefix + "-clang++.exe"),
            "-O1",
            "-fno-inline",
            *(["-static"] if static else []),
            FIXTURES / "itanium_throw.cpp",
            "-o",
            binary,
        ],
        tmp_path,
    )
    target_bin = bindir.parent / prefix / "bin"
    env = dict(
        os.environ,
        PATH=os.pathsep.join([str(target_bin), str(bindir), os.environ["PATH"]]),
    )
    assert run([binary], tmp_path, env=env).split() == [
        "31",
        "43",
        "11",
        "17",
        "1",
        "53",
    ]
    lines = run([bindir / "llvm-nm.exe", "-n", binary], tmp_path).splitlines()
    symbols = {
        parts[2].removeprefix("_") if width == 4 else parts[2]: int(parts[0], 16)
        for line in lines
        if len(parts := line.split()) == 3
    }
    if not static:
        headers = run(
            [bindir / "llvm-readobj.exe", "--file-headers", "--coff-imports", binary],
            tmp_path,
        )
        base = int(re.search(r"ImageBase: (0x[0-9a-fA-F]+)", headers)[1], 16)
        (module,) = [
            rec for rec in headers.split("Import {") if "Name: libc++.dll" in rec
        ]
        names = re.findall(r"Symbol: (\S+) ", module)
        slot = (
            base
            + int(re.search(r"ImportAddressTableRVA: (0x[0-9A-Fa-f]+)", module)[1], 16)
            + width * names.index("_ZTIi")
        )
    if stripped:
        run([bindir / "llvm-strip.exe", "--strip-all", binary], tmp_path)
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "throw.i64"

    def verify(client):
        def throws(name):
            result = client.call(
                "cpp_evidence", addr=hex(symbols[name]), scope="function"
            )
            return [e for e in result["observations"] if e["kind"] == "throw"]

        (scalar,) = throws("raise_number")
        assert scalar["type_name"] == "int" and scalar["raw_name"] == "i"
        assert scalar["destructor"] is None
        if static:
            assert scalar["type_evidence"] == "type_info" and scalar[
                "type_descriptor"
            ] == hex(symbols["_ZTIi"])
            assert scalar["target"] == hex(symbols["__cxa_throw"])
            assert scalar["runtime_evidence"] == "libcpp_primary_exception"
            assert scalar["unwind_target"] == hex(symbols["_Unwind_RaiseException"])
            assert scalar["primary_initializer"] == hex(
                symbols["__cxa_init_primary_exception"]
            )
        else:
            assert scalar["type_evidence"] == "pe_import" and scalar[
                "type_import_address"
            ] == hex(slot)
            assert scalar["import_module"].lower() in ("libc++", "libc++.dll")
            assert "type_descriptor" not in scalar and scalar["destructor"] is None
        (obj,) = throws("raise_object")
        assert obj["type_name"] == "Error" and obj["type_descriptor"] == hex(
            symbols["_ZTI5Error"]
        )
        assert obj["destructor"] == hex(symbols["_ZN5ErrorD1Ev"])
        choices = throws("raise_choice")
        recovered = {
            t["type_descriptor"]
            for event in choices
            for t in event.get("type_candidates", [event])
        }
        assert recovered == {hex(symbols["_ZTI1A"]), hex(symbols["_ZTI1B"])}
        for name in ("raise_dynamic", "raise_selected"):
            (unknown,) = throws(name)
            assert {
                "type_descriptor",
                "type_candidates",
                "type_import_address",
                "type_name",
            }.isdisjoint(unknown)
        return scalar

    with live_session(binary, load_exports=False) as client:
        verify(client)
        save_and_verify(client, saved)
    with live_session(saved, load_exports=False) as client:
        scalar = verify(client)
        if static:
            detail = client.call("cpp_evidence", addr=scalar["target"], scope="symbols")
            assert (
                detail["kind"] == "throw"
                and detail["exception_class_load"] == scalar["exception_class_load"]
            )
            call = int(detail["unwind_call"], 16)
            other = symbols["raise_number"]
            client.python(f"""import ida_bytes
assert ida_bytes.get_byte({call}) == 0xe8
ida_bytes.patch_dword({call}+1, ({other}-{call}-5) & 0xffffffff)""")
            assert not client.call(
                "cpp_evidence", addr=scalar["target"], scope="symbols"
            )["recognized"]
            dest = int(detail["unwind_target"], 16)
            client.python(
                f"import ida_bytes;ida_bytes.patch_dword({call}+1, ({dest}-{call}-5) & 0xffffffff)"
            )
            assert client.call("cpp_evidence", addr=scalar["target"], scope="symbols")[
                "recognized"
            ]
            tag = int(detail["exception_class_load"], 16)
            client.python(f"""import idautils, ida_bytes
site = {tag} + idautils.DecodeInstruction({tag}).ops[1].offb
ida_bytes.patch_byte(site, ida_bytes.get_byte(site) ^ 1)""")
            assert not client.call(
                "cpp_evidence", addr=scalar["target"], scope="symbols"
            )["recognized"]
            events = client.call(
                "cpp_evidence", addr=hex(symbols["raise_number"]), scope="function"
            )["observations"]
            assert all(e["kind"] != "throw" for e in events)
