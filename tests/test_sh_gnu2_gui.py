"""Exercise the pre-Itanium GNU C++ ABI on SuperH using the original 1999 frontend."""

import os
import shutil

import pytest

from test_cpp_artifacts_gui import run
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session
from test_legacy_cpp_gui import check_gnu2_vtables


@pytest.mark.skipif(not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI")
@pytest.mark.parametrize("layout", ["thunk", "delta16", "delta32"])
@pytest.mark.parametrize("endian", ["little", "big"])
def test_sh4_gnu2952(layout, endian, tmp_path, monkeypatch):
    arch = "SH4EB" if endian == "big" else "SH4"
    keys = (
        "CPP_SH_GCC2952_ROOT",
        f"CPP_WSL_{arch}_GXX",
        f"CPP_WSL_QEMU_{arch}",
        f"CPP_WSL_{arch}_SYSROOT",
    )
    for key in keys:
        if not os.environ.get(key):
            pytest.skip("set " + key)
    root, linker, emulator, sysroot = (os.environ[key] for key in keys)
    wsl = ["wsl", "-d", os.environ.get("CPP_WSL_DISTRO", "Ubuntu"), "--exec"]
    gcc = root + "/gcc-2.95.2/gcc"
    frontend = root + "/build/gcc/cc1plus"
    for src in ("legacy_classes.cpp", "corpus.h"):
        shutil.copy(FIXTURES / src, tmp_path / src)
    # The Linux CRT invokes the entry and constructors. Avoid the bare-metal
    # sh-elf frontend's additional __main startup hook by giving it a C++ name.
    cpp = [
        "cpp",
        "-x",
        "c++",
        "-nostdinc",
        "-undef",
        "-D__GNUG__=2",
        "-D__GNUC__=2",
        "-D__GNUC_MINOR__=95",
        "-D__SIZE_TYPE__=unsigned int",
        "-D__PTRDIFF_TYPE__=int",
    ]
    codegen = [
        "-quiet",
        "-O1",
        "-m4",
        "-mb" if endian == "big" else "-ml",
        "-fno-leading-underscore",
        "-frtti",
    ]
    runtime = ["tinfo", "tinfo2", "exception", "new2"]
    for name in runtime:
        exception = name == "exception"
        run(
            [
                *wsl,
                *cpp,
                "-I" + gcc + "/ginclude",
                "-I" + gcc + "/cp/inc",
                "-I" + gcc,
                "-I" + gcc + "/../include",
                *(["-D__EXCEPTIONS"] if exception else []),
                *(["-DL_op_delete"] if name == "new2" else []),
                gcc + "/cp/" + name + ".cc",
                "-o",
                name + ".ii",
            ],
            tmp_path,
        )
        run(
            [
                *wsl,
                frontend,
                *codegen,
                "-fvtable-thunks",
                "-ffunction-sections",
                "-fdata-sections",
                "-fexceptions" if exception else "-fno-exceptions",
                name + ".ii",
                "-o",
                name + ".s",
            ],
            tmp_path,
        )
        run([*wsl, linker, "-c", name + ".s", "-o", name + ".o"], tmp_path)
    define = {
        "thunk": [],
        "delta16": ["-DLEGACY_GNU_DELTA=short"],
        "delta32": ["-DLEGACY_GNU_DELTA=int"],
    }[layout]
    flags = {
        "thunk": ["-fvtable-thunks"],
        "delta16": ["-fno-vtable-thunks"],
        "delta32": ["-fno-vtable-thunks", "-fhuge-objects"],
    }[layout]
    run(
        [
            *wsl,
            *cpp,
            "-DLEGACY_GNU",
            "-Dmain=sh_legacy_entry",
            *define,
            "legacy_classes.cpp",
            "-o",
            "fixture.ii",
        ],
        tmp_path,
    )
    run(
        [
            *wsl,
            frontend,
            *codegen,
            *flags,
            "-fno-exceptions",
            "fixture.ii",
            "-o",
            "fixture.s",
        ],
        tmp_path,
    )
    run(
        [
            *wsl,
            linker,
            "-no-pie",
            *(["-static"] if endian == "big" else []),
            "-Wl,--gc-sections",
            "-Wl,--defsym,main=sh_legacy_entry__FiPPc",
            "fixture.s",
            *[n + ".o" for n in runtime],
            "-o",
            "fixture",
        ],
        tmp_path,
    )
    oracle = run([*wsl, emulator, "-L", sysroot, "./fixture"], tmp_path)
    binary = tmp_path / "fixture"
    check_gnu2_vtables(
        binary,
        oracle,
        layout,
        tmp_path,
        monkeypatch,
        sh4=True,
        big_endian=endian == "big",
    )
    if layout == "thunk":
        with live_session(tmp_path / "reopened.i64", load_exports=False) as c:
            primary = next(
                line.split()[1]
                for line in oracle.splitlines()
                if line.startswith("primary ")
            )
            query = dict(scope="tables", addr=hex(int(primary)))
            table = c.call("cpp_evidence", **query)
            getter = table["type_getter"]
            c.python(f"""import idautils,ida_bytes
# The final helper constructs Gadget with its two direct bases.
delay, = [ea+2 for ea in idautils.FuncItems({getter})
          if ida_bytes.get_word(ea) & 0xF0FF == 0x400B and ida_bytes.get_word(ea+2)==0xE702]
ida_bytes.patch_word(delay,0xE700)""")
            assert c.call("cpp_evidence", **query).get("evidence") != "gnu2_rtti"
