"""Build the common C++ corpus with the original Debian PowerPC tools under QEMU."""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    root, qemu32, emulator, bits, symbols, optimization = sys.argv[1:]
    root = Path(root)
    wide = bits == "64"
    lib = root / ("lib64" if wide else "lib")
    usr = root / "usr" / lib.name
    loader = "ld64.so.1" if wide else "ld.so.1"
    host = [
        qemu32,
        "-L",
        root,
        root / "lib/ld.so.1",
        "--library-path",
        f"{root}/lib:{root}/usr/lib",
    ]
    target = [emulator, "-L", root, lib / loader, "--library-path", f"{lib}:{usr}"]
    (cc,) = (root / "usr/lib/gcc").glob("*/*/cc1plus")
    gcc = cc.parent / "64" if wide else cc.parent
    output = Path.cwd() / "fixture"

    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        for source in ("cpp_artifacts.cpp", "corpus.h"):
            shutil.copyfile(Path(__file__).with_name(source), work / source)

        def tool(*args):
            subprocess.run([*host, *args], cwd=work, check=True)

        tool(
            cc,
            "-quiet",
            "-m" + bits,
            optimization,
            "-fno-inline",
            "-Doverride=",
            *(["-D_CALL_ELF=1"] if wide else []),
            "cpp_artifacts.cpp",
            "-o",
            "fixture.s",
        )
        tool(root / "usr/bin/as", "-a" + bits, "fixture.s", "-o", "fixture.o")
        tool(
            root / "usr/bin/ld",
            "-m",
            "elf64ppc" if wide else "elf32ppclinux",
            "--eh-frame-hdr",
            "-dynamic-linker",
            f"/{lib.name}/{loader}",
            usr / "crt1.o",
            usr / "crti.o",
            gcc / "crtbegin.o",
            "fixture.o",
            "--start-group",
            usr / "libstdc++.so.6",
            lib / "libm.so.6",
            gcc / "libgcc.a",
            lib / "libgcc_s.so.1",
            lib / "libc.so.6",
            usr / "libc_nonshared.a",
            "--end-group",
            lib / loader,
            gcc / "crtend.o",
            usr / "crtn.o",
            "-o",
            "fixture",
        )
        if symbols == "stripped":
            tool(root / "usr/bin/strip", "--strip-all", "fixture")
        libraries = subprocess.check_output(
            [*target, "--list", "./fixture"], cwd=work, text=True
        )
        for path in (usr / "libstdc++.so.6", lib / "libgcc_s.so.1", lib / "libc.so.6"):
            assert str(path) in libraries, libraries
        subprocess.run([*target, "./fixture"], cwd=work, check=True)
        shutil.copyfile(work / "fixture", output)


if __name__ == "__main__":
    main()
