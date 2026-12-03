"""Compare legacy C++ RTTI with a native program or the target linker's symbol map."""

import ast
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from test_cpp_artifacts_gui import run
from test_decomp_scan_gui import FIXTURES, gui, save_and_verify

pytestmark = pytest.mark.skipif(
    not os.environ.get("IDA_GUI"), reason="requires IDA_GUI"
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
    with gui(binary, load_exports=False) as c:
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
        save_and_verify(c, saved)
    with gui(saved, load_exports=False) as c:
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
    with gui(binary, load_exports=False) as c:
        assert not c.call("cpp_evidence", addr=hex(addr))["recognized"]


@pytest.mark.parametrize("family", ["bcc55", "dmc"])
def test_classic_win32(family, tmp_path, monkeypatch):
    root = compiler_root("CPP_" + family.upper())
    bin_dir = root / "bin"
    env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"])
    shutil.copyfile(FIXTURES / "legacy_classes.cpp", tmp_path / "fixture.cpp")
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
    else:
        options = [str(bin_dir / "dmc.exe"), "-Ae", "-Ar"]
        kind = "digital_mars_rtti"
    run([*options, "fixture.cpp"], tmp_path, env=env)
    binary = tmp_path / "fixture.exe"
    oracle = run([str(binary)], tmp_path)
    assert "sample::Gadget | sample::Diamond" in oracle
    native = {
        r[0]: list(map(int, r[1:]))
        for line in oracle.splitlines()
        if (r := line.split()) and r[0] != "types"
    }
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with gui(binary, load_exports=False) as c:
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
            if family == "bcc55":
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
        save_and_verify(c, saved)
    with gui(saved, load_exports=False) as c:
        assert c.call("cpp_evidence", addr=hex(ea))["class_name"] == "sample::Diamond"
        pos = ea - 12 - row.get("vfptr_offset", 0) if family == "bcc55" else ea - 4
        c.python(f"import ida_bytes\nida_bytes.patch_dword({pos},0xdeadbeef)")
        assert not c.call("cpp_evidence", addr=hex(ea))["recognized"]


def test_gnu_295_thunk_vtables(tmp_path, monkeypatch):
    root = os.environ.get("CPP_GNU295_ROOT")
    qemu = os.environ.get("CPP_WSL_QEMU_I386")
    if not root or not qemu or not os.environ.get("CPP_WSL_DISTRO"):
        pytest.skip("set CPP_GNU295_ROOT, CPP_WSL_QEMU_I386 and CPP_WSL_DISTRO")
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    gcc = root + "/usr/lib/gcc-lib/i386-linux/2.95.2"
    libs = root + "/usr/lib"
    shutil.copyfile(FIXTURES / "legacy_classes.cpp", tmp_path / "fixture.cpp")
    run(
        [
            *wsl,
            "cpp",
            "-P",
            "-nostdinc",
            "-DLEGACY_GNU",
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
            "-O0",
            "fixture.ii",
            "-o",
            "fixture.s",
        ],
        tmp_path,
    )
    run([*wsl, "as", "--32", "-o", "fixture.o", "fixture.s"], tmp_path)
    run(
        [
            *wsl,
            "ld",
            "-melf_i386",
            "-static",
            "-o",
            "fixture",
            libs + "/crt1.o",
            libs + "/crti.o",
            gcc + "/crtbegin.o",
            "fixture.o",
            "--start-group",
            libs + "/libstdc++-libc6.1-2.a.3",
            libs + "/libc.a",
            gcc + "/libgcc.a",
            "--end-group",
            gcc + "/crtend.o",
            libs + "/crtn.o",
        ],
        tmp_path,
    )
    oracle = run([*wsl, qemu, "-L", root, "./fixture"], tmp_path)
    native = {
        r[0]: list(map(int, r[1:]))
        for line in oracle.splitlines()
        if (r := line.split())
    }
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with gui(tmp_path / "fixture", load_exports=False) as c:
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
            assert (
                int(row["slots"][0]["ea"], 16) == ea + 8
                and int(row["slots"][0]["target"], 16) == fn
            )
            if label == "primary":
                assert [b["name"] for b in row["bases"]] == [
                    "sample::Gadget",
                    "sample::Left",
                    "sample::Right",
                ]
            if label == "shared":
                shared = [b for b in row["bases"] if b["name"] == "sample::Shared"]
                assert len(shared) == 2 and all(b["virtual"] for b in shared)
            for field, kind in [
                ("type_getter", "type_getter"),
                ("type_descriptor", "type_storage"),
            ]:
                assert (
                    c.call("cpp_evidence", addr=row[field], scope="symbols")["kind"]
                    == kind
                )
        assert not c.call("cpp_evidence", addr=hex(native["handlers"][0]))["recognized"]
        obj = 0x30000000
        words = native["object"]
        top = native["top"][0]
        words = [obj + w - top if top <= w < top + 4 * len(words) else w for w in words]
        blob = b"".join(w.to_bytes(4, "little") for w in words)
        c.python(
            f"import ida_segment,ida_bytes\nassert ida_segment.add_segm(0,{obj},{obj + 4096},'layout','DATA')\nida_bytes.put_bytes({obj},{blob!r})"
        )
        ea = native["shared"][0]
        result = c.call("cpp_evidence", addr=hex(ea), object_addr=hex(obj))
        assert {
            b["object_offset"] for b in result["bases"] if b["name"] == "sample::Shared"
        } == {native["shared"][1]}
        assert c.call("cpp_evidence", start=hex(ea), count=1, scope="tables")["tables"][
            0
        ]["address"] == hex(ea)
        save_and_verify(c, tmp_path / "reopened.i64")
    with gui(tmp_path / "reopened.i64", load_exports=False) as c:
        assert c.call("cpp_evidence", addr=hex(ea))["evidence"] == "gnu2_rtti"
