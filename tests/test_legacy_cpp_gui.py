"""Compare legacy C++ RTTI with a native program or the target linker's symbol map."""

import ast
import os
import re
from pathlib import Path
import shutil
import subprocess

import pytest

from test_cpp_artifacts_gui import run
from cpp_recovery_checks import check_recovery
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify

pytestmark = pytest.mark.skipif(
    not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI"
)


def compiler_root(key):
    if not os.environ.get(key):
        pytest.skip("set " + key)
    return Path(os.environ[key])


def watcom_build(version, target, folder, rtti=True):
    root = compiler_root("CPP_WATCOM_" + version)
    host = root / ("binnt64" if (root / "binnt64/wcl386.exe").exists() else "binnt")
    env = dict(
        os.environ,
        WATCOM=str(root),
        PATH=os.pathsep.join(map(str, (host, root / "binw", os.environ["PATH"]))),
        INCLUDE=os.pathsep.join(map(str, (root / "h", root / "h/nt"))),
    )
    shutil.copyfile(FIXTURES / "legacy_classes.cpp", folder / "fixture.cpp")
    shutil.copyfile(FIXTURES / "corpus.h", folder / "corpus.h")
    system = {"nt": "nt", "dos": "dos4g", "os2": "os2v2"}[target]
    sdk_libs = []
    if version == "11" and target in ("nt", "os2"):
        # The 11.0c public archive omits third-party OS import libraries.
        sdk = compiler_root("CPP_WATCOM_19") / "lib386" / target
        sdk_libs = ["kernel32.lib", "user32.lib"] if target == "nt" else ["os2386.lib"]
        for library in sdk_libs:
            shutil.copyfile(sdk / library, folder / library)
    run(
        [
            str(host / "wcl386.exe"),
            "-zq",
            "-bt=" + target,
            "-l=" + system,
            "-xr" if rtti else "-dNO_RTTI",
            "-fm=fixture",
            "-fe=fixture",
            "fixture.cpp",
            *sdk_libs,
        ],
        folder,
        env=env,
    )
    binary = folder / "fixture.exe"
    if target == "nt":
        oracle = run([str(binary)], folder)
    elif target == "dos":
        dosbox = compiler_root("CPP_DOSBOX")
        extender = root / "binw/dos4gw.exe"
        if not extender.is_file():
            extender = compiler_root("CPP_WATCOM_19") / "binw/dos4gw.exe"
        shutil.copyfile(extender, folder / "dos4gw.exe")
        run(
            [
                str(dosbox),
                "-noconsole",
                "-c",
                f'mount c "{folder}"',
                "-c",
                "c:",
                "-c",
                "dos4gw fixture.exe > oracle.txt",
                "-c",
                "exit",
            ],
            folder,
            env=dict(env, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy"),
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        oracle = (folder / "oracle.txt").read_text()
    else:
        oracle = ""
    return binary, oracle


def map_address(path, suffix, segments):
    for line in path.read_text(errors="replace").splitlines():
        if line.rstrip().endswith(suffix):
            raw = line.split()[0].rstrip("+*")
            if ":" in raw:
                selector, off = raw.split(":")
                return segments[int(selector, 16)] + int(off, 16)
            return int(raw, 16)
    raise AssertionError("Missing linker symbol " + suffix)


@pytest.mark.parametrize("version", ["11", "19", "2"])
@pytest.mark.parametrize("target", ["nt", "dos", "os2"])
def test_watcom_rtti(version, target, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, oracle = watcom_build(version, target, tmp_path)
    native = {
        r[0]: list(map(int, r[1:]))
        for line in oracle.splitlines()
        if (r := line.split())
        and r[0]
        in {
            "primary",
            "secondary",
            "shared",
            "template",
            "handlers",
            "offsets",
            "object",
        }
    }
    if target != "os2":
        assert "object" in native and "$Gadget$" in oracle, oracle
    saved = tmp_path / "restored.i64"
    with live_session(binary, load_exports=False) as c:
        segments = ast.literal_eval(
            c.python(
                "import ida_segment,idautils\nprint({ida_segment.getseg(ea).sel:ea for ea in idautils.Segments()})"
            )
        )
        symbols = tmp_path / "fixture.map"
        code = map_address(symbols, "sample::Gadget::left()", segments)
        handlers = map_address(symbols, "handlers[])()", segments)
        dseg = int(
            c.python(
                f"import ida_segment\nprint(ida_segment.getseg({handlers}).start_ea)"
            )
        )
        page = c.call("cpp_evidence", start=hex(dseg), count=1024, scope="tables")
        found = [r for r in page["tables"] if r["evidence"] == "watcom_rtti"]
        gadgets = [r for r in found if r["class_name"] == "sample::Gadget"]
        assert {r["vfptr_offset"] for r in gadgets} == {0, 4}, page
        first = next(r for r in gadgets if not r["vfptr_offset"])
        row = c.call("cpp_evidence", addr=first["address"])
        assert int(row["slots"][0]["target"], 16) == code
        assert [(r["name"], r["offset"]) for r in row["bases"][1:]] == [
            ("sample::Left", 0),
            ("sample::Right", 4),
        ]
        assert any(r["class_name"] == "sample::Box<int>" for r in found)
        diamond = [r for r in found if r["class_name"] == "sample::Diamond"]
        assert diamond
        assert not c.call("cpp_evidence", addr=hex(handlers))["recognized"]
        if native:
            data_slide = handlers - native["handlers"][0]
            text_slide = code - native["primary"][2]
            for label in ("primary", "secondary", "shared", "template"):
                addr, offset, fn = native[label]
                row = c.call("cpp_evidence", addr=hex(addr + data_slide))
                assert (
                    row["evidence"] == "watcom_rtti" and row["vfptr_offset"] == offset
                )
                assert int(row["slots"][0]["target"], 16) == fn + text_slide
            # Copy the observed vbptr and vfptr into an IDB object at a known address.
            top = 0x30000000
            words = native["object"]
            for index in {0, native["shared"][1] // 4}:
                words[index] += data_slide
            blob = b"".join((word & 0xFFFFFFFF).to_bytes(4, "little") for word in words)
            c.python(
                f"import ida_segment,ida_bytes\nassert ida_segment.add_segm(0,{top},{top + 4096},'layout','DATA')\nida_bytes.put_bytes({top},{blob!r})"
            )
            detail = c.call(
                "cpp_evidence",
                addr=hex(native["shared"][0] + data_slide),
                object_addr=hex(top),
            )
            offsets = {b["name"]: b["object_offset"] for b in detail["bases"]}
            assert [
                offsets["sample::" + n] for n in ("Arm", "Other", "Shared")
            ] == native["offsets"]
        check_recovery(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        check_recovery(c, reopen=True)
        assert (
            c.call("cpp_evidence", addr=first["address"])["class_name"]
            == "sample::Gadget"
        )
        damaged = int(first["address"], 16)
        c.python(f"import ida_bytes\nida_bytes.patch_dword({damaged - 4},0xfffffff0)")
        assert not c.call("cpp_evidence", addr=hex(damaged))["recognized"]


def test_watcom_rtti_disabled(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, oracle = watcom_build("19", "nt", tmp_path, False)
    addr = int(
        next(
            line.split()[1]
            for line in oracle.splitlines()
            if line.startswith("primary ")
        )
    )
    with live_session(binary, load_exports=False) as c:
        assert not c.call("cpp_evidence", addr=hex(addr))["recognized"]


@pytest.mark.parametrize("family", ["bcc55", "bcc102", "dmc", "vc6", "vc2003"])
def test_classic_win32(family, tmp_path, monkeypatch):
    root = compiler_root("CPP_" + family.upper())
    bin_dir = root / "bin"
    env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"])
    shutil.copyfile(FIXTURES / "legacy_classes.cpp", tmp_path / "fixture.cpp")
    shutil.copyfile(FIXTURES / "corpus.h", tmp_path / "corpus.h")
    if family == "bcc55":
        options = [
            str(bin_dir / "bcc32.exe"),
            "-q",
            "-RT",
            "-v-",
            "-I" + str(root / "include"),
            "-L" + str(root / "lib"),
        ]
        kind = "borland_rtti"
    elif family == "bcc102":
        options = [str(bin_dir / "bcc32c.exe")]
        kind = "itanium_rtti"
    elif family == "dmc":
        options = [str(bin_dir / "dmc.exe"), "-Ae", "-Ar"]
        kind = "digital_mars_rtti"
    else:
        env.update(
            PATH=str(root.parent / "Common7" / "IDE") + os.pathsep + env["PATH"],
            INCLUDE=str(root / "include"),
            LIB=os.pathsep.join(map(str, (root / "lib", root / "PlatformSDK" / "lib"))),
        )
        options = [str(bin_dir / "cl.exe"), "/nologo", "/GR", "/GX", "/MT", "/O1"]
        kind = "msvc_rtti"
    run([*options, "fixture.cpp"], tmp_path, env=env)
    binary = tmp_path / "fixture.exe"
    oracle = run([str(binary)], tmp_path)
    assert "Gadget" in oracle and "Diamond" in oracle
    native = {
        r[0]: list(map(int, r[1:]))
        for line in oracle.splitlines()
        if (r := line.split()) and r[0] != "types"
    }
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary, load_exports=False) as c:
        for label, name in [
            ("primary", "Gadget"),
            ("secondary", "Gadget"),
            ("shared", "Diamond"),
            ("template", "Box"),
        ]:
            ea, offset, fn = native[label]
            row = c.call("cpp_evidence", addr=hex(ea))
            assert row.get("evidence") == kind and name in row["class_name"], row
            assert int(row["slots"][0]["target"], 16) == fn
            if family != "dmc":
                assert row["vfptr_offset"] == offset
            else:
                assert "vfptr_offset" not in row
            if label == "primary":
                assert [b["name"] for b in row["bases"]] == [
                    "sample::Gadget",
                    "sample::Left",
                    "sample::Right",
                ]
            if label == "shared":
                assert {"sample::Shared", "sample::Other", "sample::Arm"} <= {
                    b["name"] for b in row["bases"]
                }
        assert not c.call("cpp_evidence", addr=hex(native["handlers"][0]))["recognized"]
        top = 0x30000000
        words = native["object"]
        native_top = native["top"][0]
        words = [
            top + w - native_top if native_top <= w < native_top + 4 * len(words) else w
            for w in words
        ]
        blob = b"".join(w.to_bytes(4, "little") for w in words)
        c.python(
            f"import ida_segment,ida_bytes\nassert ida_segment.add_segm(0,{top},{top + 4096},'layout','DATA')\nida_bytes.put_bytes({top},{blob!r})"
        )
        ea = native["shared"][0]
        row = c.call("cpp_evidence", addr=hex(ea), object_addr=hex(top))
        assert row["vfptr_offset"] == native["shared"][1]
        for name, offset in zip(("Arm", "Other", "Shared"), native["offsets"]):
            assert {
                b["object_offset"]
                for b in row["bases"]
                if b["name"] == "sample::" + name
            } == {offset}
        page = c.call("cpp_evidence", start=hex(ea), scope="tables", count=1)
        assert page["tables"][0]["evidence"] == kind
        saved = tmp_path / "restored.i64"
        check_recovery(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        check_recovery(c, reopen=True)
        assert c.call("cpp_evidence", addr=hex(ea))["class_name"] == "sample::Diamond"
        pos = int(row["primary_table"], 16) - 12 if family == "bcc55" else ea - 4
        c.python(f"import ida_bytes\nida_bytes.patch_dword({pos},0xdeadbeef)")
        assert c.call("cpp_evidence", addr=hex(ea)).get("evidence") != kind


GNU2_COMPILERS = pytest.mark.parametrize(
    "setting,tool_dir,cxx_archive",
    [
        ("CPP_EGCS103_ROOT", "i486-linux/egcs-2.90.29", "libstdc++.a"),
        ("CPP_GNU295_ROOT", "i386-linux/2.95.2", "libstdc++-libc6.1-2.a.3"),
        (
            "CPP_EGCS112_ROOT",
            "i486-linux/egcs-2.91.66",
            "libstdc++-2-libc6.0-1-2.9.0.a",
        ),
    ],
    ids=["egcs-1.0.3", "gcc-2.95.2", "egcs-1.1.2"],
)


@GNU2_COMPILERS
@pytest.mark.parametrize("layout", ["thunk", "delta16", "delta32"])
def test_gnu2_vtables(setting, tool_dir, cxx_archive, layout, tmp_path, monkeypatch):
    run_gnu2_layout(setting, tool_dir, cxx_archive, layout, tmp_path, monkeypatch)


@GNU2_COMPILERS
def test_optimized_gnu2_vtables(setting, tool_dir, cxx_archive, tmp_path, monkeypatch):
    run_gnu2_layout(
        setting,
        tool_dir,
        cxx_archive,
        "delta16",
        tmp_path,
        monkeypatch,
        optimization="-O2",
    )


def test_gnu27_vtables(tmp_path, monkeypatch):
    run_gnu2_layout(
        "CPP_GNU272_ROOT",
        "i486-linux/2.7.2.3",
        "libstdc++.a",
        "delta16",
        tmp_path,
        monkeypatch,
        startup_rtti=True,
    )


@pytest.mark.parametrize(
    ("layout", "optimization"),
    [("thunk", "-O0"), ("delta16", "-O0"), ("delta32", "-O0"), ("delta16", "-O2")],
)
def test_m68k_egcs103(layout, optimization, tmp_path, monkeypatch):
    run_gnu2_layout(
        "CPP_M68K_EGCS103_ROOT",
        "m68k-linux/egcs-2.90.29",
        "libstdc++.a",
        layout,
        tmp_path,
        monkeypatch,
        optimization=optimization,
    )


def run_gnu2_layout(
    setting,
    tool_dir,
    cxx_archive,
    layout,
    tmp_path,
    monkeypatch,
    *,
    startup_rtti=False,
    optimization="-O0",
):
    root = os.environ.get(setting)
    m68k = setting == "CPP_M68K_EGCS103_ROOT"
    emulator = "CPP_WSL_QEMU_M68K" if m68k else "CPP_WSL_QEMU_I386"
    qemu = os.environ.get(emulator)
    if not root or not qemu or not os.environ.get("CPP_WSL_DISTRO"):
        pytest.skip(f"set {setting}, {emulator} and CPP_WSL_DISTRO")
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    gcc = root + "/usr/lib/gcc-lib/" + tool_dir
    libs = root + "/usr/lib"
    shutil.copyfile(FIXTURES / "legacy_classes.cpp", tmp_path / "fixture.cpp")
    shutil.copyfile(FIXTURES / "corpus.h", tmp_path / "corpus.h")
    cpp_flags = ["-P"]
    assembler = ["as", "--32"]
    linker = ["ld"]
    if startup_rtti:
        # Keep the header line markers for GCC 2.7's pragma interface and use the
        # corresponding linker script to run global RTTI constructors at startup.
        cpp_flags = [
            "-DLEGACY_GNU272",
            "-I" + root + "/usr/include/g++",
            "-I" + root + "/usr/include",
        ]
        assembler = [qemu, "-L", root, root + "/usr/bin/as"]
        linker = [
            qemu,
            "-L",
            root,
            root + "/usr/bin/ld",
            "-T",
            root + "/usr/lib/ldscripts/elf_i386.x",
        ]
    if m68k:
        assembler = [qemu, "-L", root, root + "/usr/bin/as"]
        linker = [
            qemu,
            "-L",
            root,
            root + "/usr/bin/ld",
            "-T",
            root + "/usr/lib/ldscripts/m68kelf.x",
        ]
    no_namespace = startup_rtti or m68k or setting == "CPP_EGCS103_ROOT"
    if no_namespace:
        cpp_flags.append("-DLEGACY_NO_NAMESPACE")
    run(
        [
            *wsl,
            "cpp",
            *cpp_flags,
            "-nostdinc",
            "-DLEGACY_GNU",
            *(
                ["-DLEGACY_GNU_DELTA=short"]
                if layout == "delta16"
                else ["-DLEGACY_GNU_DELTA=int"]
                if layout == "delta32"
                else []
            ),
            "-x",
            "c++",
            "fixture.cpp",
            "fixture.ii",
        ],
        tmp_path,
    )
    run(
        [
            *wsl,
            qemu,
            "-L",
            root,
            gcc + "/cc1plus",
            "-quiet",
            optimization,
            *(["-frtti"] if startup_rtti else []),
            *(["-fno-vtable-thunks"] if layout != "thunk" else []),
            *(["-fhuge-objects"] if layout == "delta32" else []),
            "fixture.ii",
            "-o",
            "fixture.s",
        ],
        tmp_path,
    )
    run([*wsl, *assembler, "-o", "fixture.o", "fixture.s"], tmp_path)
    run(
        [
            *wsl,
            *linker,
            *([] if m68k else ["-melf_i386"]),
            "-static",
            "-o",
            "fixture",
            libs + "/crt1.o",
            libs + "/crti.o",
            gcc + "/crtbegin.o",
            "fixture.o",
            "--start-group",
            libs + "/" + cxx_archive,
            libs + "/libc.a",
            gcc + "/libgcc.a",
            "--end-group",
            gcc + "/crtend.o",
            libs + "/crtn.o",
        ],
        tmp_path,
    )
    oracle = run([*wsl, qemu, "-L", root, "./fixture"], tmp_path)
    check_gnu2_vtables(
        tmp_path / "fixture",
        oracle,
        layout,
        tmp_path,
        monkeypatch,
        startup_rtti=startup_rtti,
        m68k=m68k,
        ns="" if no_namespace else "sample::",
        check_inlined=optimization == "-O2" and setting == "CPP_GNU295_ROOT",
    )


@pytest.mark.parametrize("layout", ["thunk", "delta16", "delta32"])
def test_djgpp_vtables(layout, tmp_path, monkeypatch):
    root = compiler_root("CPP_DJGPP2952")
    box = compiler_root("CPP_DOSBOX")
    shutil.copyfile(FIXTURES / "legacy_classes.cpp", tmp_path / "fixture.cpp")
    shutil.copyfile(FIXTURES / "corpus.h", tmp_path / "corpus.h")
    if layout == "delta16":
        # The packed -4 adjustment becomes 0xfffc when read as an unsigned
        # pointer. Make that address fall inside the executable code segment.
        with (tmp_path / "fixture.cpp").open("a", encoding="ascii") as source:
            source.write('\nasm(".text\\n.space 73728, 0x90");\n')
    # Use the original library with an 8.3 name visible to DOSBox.
    shutil.copyfile(root / "lib/libstdcxx.a", tmp_path / "cxx.a")
    flags = {
        "thunk": "-fvtable-thunks",
        "delta16": "-fno-vtable-thunks -DLEGACY_GNU_DELTA=short",
        "delta32": "-fno-vtable-thunks -fhuge-objects -DLEGACY_GNU_DELTA=int",
    }[layout]
    (tmp_path / "args.rsp").write_text(
        f"-O0 -frtti -DLEGACY_GNU {flags} -c fixture.cpp -o fixture.o", encoding="ascii"
    )
    (tmp_path / "build.bat").write_text(
        "\n".join(
            [
                "@echo off",
                r"set DJGPP=T:\DJGPP.ENV",
                r"set PATH=T:\BIN",
                "set TMPDIR=C:\\",
                "redir -o build.txt -eo gpp @args.rsp",
                "if errorlevel 1 goto done",
                "redir -o link.txt -eo gcc fixture.o cxx.a -o fixture.exe",
                "if errorlevel 1 goto done",
                "fixture.exe > oracle.txt",
                "if errorlevel 1 goto done",
                "nm -n fixture.exe > syms.txt",
                ":done",
            ]
        )
        + "\n",
        encoding="ascii",
    )
    cmds = [
        f'mount t "{root}"',
        f'mount c "{tmp_path}"',
        "c:",
        "call build.bat",
        "exit",
    ]
    run(
        [box, "-noconsole", *(arg for cmd in cmds for arg in ("-c", cmd))],
        tmp_path,
        env=dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy"),
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    binary = tmp_path / "fixture.exe"
    assert (tmp_path / "fixture.o").exists(), (tmp_path / "build.txt").read_text()
    assert binary.exists(), (tmp_path / "link.txt").read_text()
    oracle = (tmp_path / "oracle.txt").read_text()
    table = int(re.search(r"^primary (\d+)", oracle, re.M)[1])
    symbols = (tmp_path / "syms.txt").read_text()
    prefix = "___vt_" if layout == "thunk" else "__vt$"
    assert re.search(
        rf"^{table:08x} \w {re.escape(prefix)}Q26sample6Gadget$", symbols, re.M
    )
    check_gnu2_vtables(binary, oracle, layout, tmp_path, monkeypatch, djgpp=True)


@pytest.mark.parametrize("layout", ["thunk", "delta16", "delta32"])
def test_mingw295_vtables(layout, tmp_path, monkeypatch):
    root = os.environ.get("CPP_MINGW295_ROOT")
    distro = os.environ.get("CPP_WSL_DISTRO")
    if not root or not distro:
        pytest.skip("set CPP_MINGW295_ROOT and CPP_WSL_DISTRO")
    target = root + "/usr/i586-mingw32msvc"
    gcc = root + "/usr/lib/gcc-lib/i586-mingw32msvc/2.95.3-7"
    wsl = ["wsl", "-d", distro, "--exec"]
    source = run([*wsl, "wslpath", "-a", FIXTURES.as_posix()], tmp_path).strip()
    # cpp0 needs native Linux inodes and LF on continued macro lines.
    build = """import pathlib, shutil, subprocess, sys, tempfile
with tempfile.TemporaryDirectory() as work:
    for name in ("legacy_classes.cpp", "corpus.h"):
        (pathlib.Path(work) / name).write_text((pathlib.Path(sys.argv[1]) / name).read_text())
    subprocess.run(sys.argv[2:], cwd=work, check=True)
    shutil.copyfile(pathlib.Path(work) / "fixture.exe", "fixture.exe")
"""
    flags = {
        "thunk": ["-fvtable-thunks"],
        "delta16": ["-fno-vtable-thunks", "-DLEGACY_GNU_DELTA=short"],
        "delta32": [
            "-fno-vtable-thunks",
            "-fhuge-objects",
            "-DLEGACY_GNU_DELTA=int",
            "-DLEGACY_GNU_PADDED",
        ],
    }
    run(
        [
            *wsl,
            "python3",
            "-c",
            build,
            source,
            root + "/usr/bin/i586-mingw32msvc-g++",
            "-B" + gcc + "/",
            "-B" + target + "/bin/",
            "-B" + target + "/lib/",
            "-L" + target + "/lib",
            "-Wl,-T," + target + "/lib/ldscripts/i386pe.x",
            "-O0",
            "-DLEGACY_GNU",
            *flags[layout],
            "legacy_classes.cpp",
            "-o",
            "fixture.exe",
        ],
        tmp_path,
    )
    binary = tmp_path / "fixture.exe"
    oracle = run([binary], tmp_path)
    check_gnu2_vtables(
        binary, oracle, layout, tmp_path, monkeypatch, padded=layout == "delta32"
    )


def check_gnu2_vtables(
    binary,
    oracle,
    layout,
    tmp_path,
    monkeypatch,
    *,
    startup_rtti=False,
    m68k=False,
    sh4=False,
    big_endian=False,
    ns="sample::",
    check_inlined=False,
    djgpp=False,
    padded=False,
):
    native = {
        r[0]: list(map(int, r[1:]))
        for line in oracle.splitlines()
        if (r := line.split())
    }
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary, load_exports=False) as c:
        for label, name in [
            ("primary", "Gadget"),
            ("secondary", "Gadget"),
            ("shared", "Diamond"),
            ("template", "Box"),
        ]:
            ea, offset, fn = native[label]
            row = c.call("cpp_evidence", addr=hex(ea))
            assert row.get("evidence") == "gnu2_rtti" and name in row["class_name"], row
            assert row["vfptr_offset"] == offset
            stride = {"thunk": 4, "delta16": 8, "delta32": 16 if padded else 12}[layout]
            first = ea + (8 if layout == "thunk" else stride)
            assert row["slot_stride"] == stride and row["slot_encoding"] == "gnu2_" + (
                "thunk_pointer" if layout == "thunk" else layout
            )
            if layout != "thunk":
                assert int(row["slots"][0]["pointer_ea"], 16) == first + (
                    4 if layout == "delta16" else 8
                )
                if label in ("secondary", "shared"):
                    assert (
                        row["slots"][0]["this_adjustment"]
                        == native["dispatch_adjustments"][
                            0 if label == "secondary" else 1
                        ]
                        == -offset
                    )
                if label == "primary":
                    assert len(row["slots"]) == 2
                    paged = c.call("cpp_evidence", addr=hex(ea), offset=1, limit=1)
                    assert paged["slots"] == row["slots"][1:]
            assert (
                int(row["slots"][0]["ea"], 16) == first
                and int(row["slots"][0]["target"], 16) == fn
            )
            if label == "primary":
                assert (
                    c.call("cpp_evidence", addr=hex(ea), scope="symbols")["kind"]
                    == "vtable_group"
                )
                assert [b["name"] for b in row["bases"]] == [
                    ns + "Gadget",
                    ns + "Left",
                    ns + "Right",
                ]
            if m68k and label == "primary":
                assert [(b["offset"], b["access"]) for b in row["bases"][1:]] == [
                    (0, "public"),
                    (native["secondary"][1], "public"),
                ]
            if label == "shared":
                shared = [b for b in row["bases"] if b["name"] == ns + "Shared"]
                assert len(shared) == 2 and all(b["virtual"] for b in shared)
            assert (
                c.call("cpp_evidence", addr=row["type_descriptor"], scope="symbols")[
                    "kind"
                ]
                == "type_storage"
            )
            if startup_rtti:
                assert "type_getter" not in row
                call = row["type_initializer"]
                assert (
                    c.python(f"import idc\nprint(idc.print_insn_mnem({call}))")
                    == "call"
                )
            else:
                assert (
                    c.call("cpp_evidence", addr=row["type_getter"], scope="symbols")[
                        "kind"
                    ]
                    == "type_getter"
                )
        assert not c.call("cpp_evidence", addr=hex(native["handlers"][0]))["recognized"]
        obj = 0x30000000
        words = native["object"]
        top = native["top"][0]
        words = [obj + w - top if top <= w < top + 4 * len(words) else w for w in words]
        blob = b"".join(w.to_bytes(4, "big" if m68k or big_endian else "little") for w in words)
        c.python(
            f"import ida_segment,ida_bytes\nassert ida_segment.add_segm(0,{obj},{obj + 4096},'layout','DATA')\nida_bytes.put_bytes({obj},{blob!r})"
        )
        ea = native["shared"][0]
        result = c.call("cpp_evidence", addr=hex(ea), object_addr=hex(obj))
        assert {
            b["object_offset"] for b in result["bases"] if b["name"] == ns + "Shared"
        } == {native["shared"][1]}
        assert c.call("cpp_evidence", start=hex(ea), count=1, scope="tables")["tables"][
            0
        ]["address"] == hex(ea)
        check_recovery(c, decompiler=not (m68k or sh4))
        save_and_verify(c, tmp_path / "reopened.i64")
    with live_session(tmp_path / "reopened.i64", load_exports=False) as c:
        check_recovery(c, reopen=True, decompiler=not (m68k or sh4))
        saved_row = c.call("cpp_evidence", addr=hex(ea))
        assert saved_row["evidence"] == "gnu2_rtti"
        if check_inlined:
            branches = [
                b
                for b in saved_row["bases"]
                if b["name"] in ("sample::Arm", "sample::Other")
            ]
            assert len(branches) == 2
            for b in branches:
                assert "type_getter" not in b
                pc = b["type_initializer"]
                target = c.python(
                    f"import idc\nprint(idc.get_name(idc.get_operand_value({pc}, 0)))"
                )
                assert target == "__rtti_class"
                assert (
                    c.python(
                        f"print(hex(idc.get_operand_value(idc.prev_head({pc}), 0)))"
                    )
                    == b["type_descriptor"]
                )
        if m68k:
            primary = hex(native["primary"][0])
            getter = c.call("cpp_evidence", addr=primary)["type_getter"]
            flags = int(
                c.python(f"""import idautils, idc, ida_bytes
call, = [e for e in idautils.FuncItems({getter}) if idc.print_insn_mnem(e).split('.')[0] in ('bsr','jsr') and idc.get_name(idc.get_operand_value(e,0))=='__rtti_class']
pc=call
for _ in range(3): pc=idc.prev_head(pc)
print(idc.get_operand_value(pc,0)+4)""")
            )
            original = int(c.python(f"print(ida_bytes.get_dword({flags}))"))
            assert original & 3 == 1
            c.python(f"ida_bytes.patch_dword({flags},{original & ~3})")
            damaged = c.call("cpp_evidence", addr=primary)
            assert damaged.get("evidence") == "gnu2_symbol" and not damaged.get(
                "bases"
            ), damaged
            c.python(f"ida_bytes.patch_dword({flags},{original})")
            assert c.call("cpp_evidence", addr=primary)["evidence"] == "gnu2_rtti"
        if padded:
            primary = native["primary"][0]
            target_field = primary + 16 + 8
            target = native["primary"][2]
            c.python(
                f"import ida_bytes;assert ida_bytes.get_dword({target_field}) == {target}"
            )
            c.python(f"import ida_bytes;ida_bytes.patch_dword({target_field}, 0)")
            damaged = c.call("cpp_evidence", addr=hex(primary))
            assert damaged.get("evidence") != "gnu2_rtti"
            c.python(
                f"import ida_bytes;ida_bytes.patch_dword({target_field}, {target})"
            )
            restored = c.call("cpp_evidence", addr=hex(primary))
            assert restored["slots"][0]["target"] == hex(target)
        if djgpp and layout == "delta16":
            addr = native["secondary"][0]
            c.python(
                f"import ida_name, ida_segment\nassert ida_segment.getseg(0xfffc).type == ida_segment.SEG_CODE\nassert ida_name.set_name({addr}, '')"
            )
            row = c.call("cpp_evidence", addr=hex(addr))
            assert row["vfptr_offset"] == 4 and row["slots"][0]["this_adjustment"] == -4
        if startup_rtti:
            # The constructor's access array uses 0/1/2 for public/protected/private.
            call = saved_row["type_initializer"]
            access = c.python(f"""import idc, ida_bytes
pc = {call}
for _ in range(6):
    pc = idc.prev_head(pc)
print(hex(idc.get_operand_value(pc,0)))""")
            c.python(f"ida_bytes.patch_dword({access}, 9)")
            damaged = c.call("cpp_evidence", addr=hex(ea))
            assert damaged["evidence"] == "gnu2_symbol" and not damaged["bases"]
        if layout != "thunk":
            delta_size = 2 if layout == "delta16" else 4
            c.python(f"import ida_bytes\nida_bytes.patch_word({ea}+{delta_size},1)")
            assert not c.call("cpp_evidence", scope="tables", addr=hex(ea))[
                "recognized"
            ]


@pytest.mark.parametrize(
    "model,data_width,code_width",
    [("s", 2, 2), ("m", 2, 4), ("c", 4, 2), ("l", 4, 4)],
    ids=["small", "medium", "compact", "large"],
)
def test_turbo_cpp_101_vtables(model, data_width, code_width, tmp_path, monkeypatch):
    root = compiler_root("CPP_TURBO101")
    box = compiler_root("CPP_DOSBOX")
    shutil.copyfile(FIXTURES / "turbo_vtables.cpp", tmp_path / "fixture.cpp")
    shutil.copyfile(FIXTURES / "corpus.h", tmp_path / "corpus.h")
    commands = [
        f'mount t "{root}"',
        f'mount c "{tmp_path}"',
        "c:",
        r"path t:\bin",
        rf"tcc -m{model} -M -It:\include -Lt:\lib fixture.cpp > build.txt",
        "fixture.exe > oracle.txt",
        "exit",
    ]
    run(
        [box, "-noconsole", *(a for cmd in commands for a in ("-c", cmd))],
        tmp_path,
        env=dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy"),
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    binary = tmp_path / "fixture.exe"
    assert binary.exists(), (tmp_path / "build.txt").read_text()
    out = (tmp_path / "oracle.txt").read_text().splitlines()
    assert out[0] == f"widths {data_width} {code_width}"
    encoding = "far16:16" if code_width == 4 else "near16"
    evidence = (
        "far_function_table_candidate"
        if code_width == 4
        else "near_function_table_candidate"
    )
    table, handlers = [int(line.split()[1]) for line in out[1:3]]
    hdr = int.from_bytes(binary.read_bytes()[8:10], "little") * 16
    sym = (tmp_path / "fixture.map").read_text()

    def symbol_offset(name):
        match = re.search(
            r"^\s*([0-9A-Fa-f]+):([0-9A-Fa-f]+)\s+" + re.escape(name) + r"\s*$",
            sym,
            re.M,
        )
        assert match, name
        return 16 * int(match[1], 16) + int(match[2], 16)

    methods = [
        symbol_offset("Bird::" + method + "()") for method in ("first", "second")
    ]
    assert table == symbol_offset("Bird::")
    assert methods == [int(line.split()[1]) for line in out[3:5]]
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary, load_exports=False) as c:
        addresses = ast.literal_eval(
            c.python(
                f"import ida_loader\nprint([ida_loader.get_fileregion_ea({hdr}+x) for x in {[table, handlers, *methods]}])"
            )
        )
        ea = hex(addresses[0])
        assert not c.call("cpp_evidence", addr=ea)["recognized"]
        row = c.call("cpp_evidence", addr=ea, include_candidates=True)
        assert row["evidence"] == evidence and row["slot_encoding"] == encoding, row
        assert [int(r["target"], 16) for r in row["slots"]] == addresses[2:], row
        assert row["code_references"] and not row["bases"]
        if code_width == 4:
            for slot in row["slots"]:
                assert (int(slot["selector"], 16) << 4) + int(
                    slot["segment_offset"], 16
                ) == int(slot["target"], 16)
        assert not c.call(
            "cpp_evidence", addr=hex(addresses[1]), include_candidates=True
        )["recognized"]
        assert (
            c.call(
                "cpp_evidence",
                scope="tables",
                include_candidates=True,
                start=ea,
                count=1,
            )["tables"][0]["address"]
            == ea
        )
        check_recovery(c)
        save_and_verify(c, tmp_path / "turbo.i64")
    with live_session(tmp_path / "turbo.i64", load_exports=False) as c:
        check_recovery(c, reopen=True)
        assert (
            c.call("cpp_evidence", addr=ea, include_candidates=True)["slot_encoding"]
            == encoding
        )
        if code_width == 4:
            # Keep the raw segment word intact and remove only its MZ relocation.
            c.python(f"import ida_fixup\nida_fixup.del_fixup({ea}+6)")
            assert not c.call("cpp_evidence", addr=ea, include_candidates=True)[
                "recognized"
            ]


@pytest.mark.parametrize("width", [4, 8], ids=["i386", "x86_64"])
def test_cfront_method_records(width, tmp_path, monkeypatch):
    key = "CPP_WSL_CFRONT32" if width == 4 else "CPP_WSL_CFRONT"
    translator = os.environ.get(key)
    cc = "cc"
    runner = []
    if width == 4:
        cc = os.environ.get("CPP_WSL_CFRONT32_CC")
        runner = [os.environ.get("CPP_WSL_QEMU_I386")]
        if not cc or not runner[0]:
            pytest.skip("set CPP_WSL_CFRONT32_CC and CPP_WSL_QEMU_I386")
    distro = os.environ.get("CPP_WSL_DISTRO")
    if not translator or not distro:
        pytest.skip("set " + key + " and CPP_WSL_DISTRO")
    wsl = ["wsl", "-d", distro, "--exec"]
    for file in ("corpus.h", "cfront_classes.cpp", "cfront_witness.c"):
        shutil.copyfile(FIXTURES / file, tmp_path / file)
    source = run([*wsl, "cpp", "-P", "-x", "c++", "cfront_classes.cpp"], tmp_path)
    generated = run([*wsl, translator, "+a1"], tmp_path, input=source)
    assert "AT&T C++ Language System <3.0.3>" in generated
    (tmp_path / "generated.c").write_text(generated, encoding="utf-8")
    run(
        [
            *wsl,
            cc,
            *(["-static"] if width == 4 else []),
            "-std=gnu89",
            "-O1",
            "-no-pie",
            "generated.c",
            "cfront_witness.c",
            "-o",
            "fixture",
        ],
        tmp_path,
    )
    native = [
        (int(addr, 16), int(delta))
        for addr, delta in (
            ln.split()
            for ln in run([*wsl, *runner, "./fixture"], tmp_path).splitlines()
        )
    ]
    nm = {
        name: int(addr, 16)
        for line in run(
            [*wsl, "nm", "--defined-only", "fixture"], tmp_path
        ).splitlines()
        if len(parts := line.split()) == 3
        for addr, _, name in [parts]
    }
    assert len(native) == 2 and native[1][1] > 0
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "cfront.i64"

    def verify(c):
        for (addr, disp), method in zip(
            native, ("left__9WireChildFv", "right__9WireChildFv")
        ):
            row = c.call("cpp_evidence", addr=hex(addr), scope="tables")
            assert (
                row.get("evidence") == "cfront_symbol"
                and row["class_name"] == "WireChild"
            ), row
            first = row["slots"][0]
            assert (
                first["this_adjustment"] == -disp
                and first["method_index"] == 0
                and int(first["target"], 16) == nm[method]
            )
            assert (
                row["slot_stride"] == 2 * width
                and int(first["pointer_ea"], 16) == addr + 3 * width
                and row["bases"] == []
            )
            if disp:
                assert row["subobject_name"] == "WireRight" and len(row["slots"]) == 1
            else:
                assert len(row["slots"]) == 3
                assert (
                    c.call("cpp_evidence", addr=hex(addr), offset=1, limit=1)["slots"][
                        0
                    ]["index"]
                    == 1
                )
            assert c.call("cpp_evidence", scope="tables", start=hex(addr), count=1)[
                "tables"
            ][0]["address"] == hex(addr)

    with live_session(tmp_path / "fixture", load_exports=False) as c:
        verify(c)
        check_recovery(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        verify(c)
        check_recovery(c, reopen=True)
        addr = native[0][0]
        c.python(
            f"import ida_bytes\nida_bytes.put_bytes({addr + 3 * width},bytes({width}))"
        )
        assert not c.call("cpp_evidence", addr=hex(addr), scope="tables")["recognized"]
