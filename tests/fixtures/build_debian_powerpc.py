"""Build the common C++ corpus with the original Debian PowerPC or PA-RISC tools under QEMU."""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    root, qemu32, emulator, bits, symbols, optimization, source_name = sys.argv[1:]
    root = Path(root)
    wide = bits == "64"
    hppa = bits == "hppa"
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
    target = [
        emulator,
        *(["-E", "LD_BIND_NOW=1"] if hppa else []),
        "-L",
        root,
        lib / loader,
        "--library-path",
        f"{lib}:{usr}",
    ]
    (cc,) = (root / "usr/lib").glob("gcc*/*/*/cc1plus")
    (stdlib,) = usr.glob("libstdc++.so.[0-9]")
    gcc = cc.parent / "64" if wide else cc.parent
    gcc30 = cc.parent.name == "3.0.4"
    if gcc30:
        # glibc 2.2.5 requires invocation through the executable's PT_INTERP.
        host = [qemu32, "-L", root, "-E", f"LD_LIBRARY_PATH={lib}:{usr}"]
        target = [*host, "-E", "LD_BIND_NOW=1"]
    shared_gcc = [] if gcc30 else [lib / "libgcc_s.so.1"]
    output = Path.cwd() / "fixture"

    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        for source in (source_name, "corpus.h"):
            shutil.copyfile(Path(__file__).with_name(source), work / source)

        def tool(*args):
            subprocess.run([*host, *args], cwd=work, check=True)

        includes = []
        headers = root / "usr/include/c++" / cc.parent.name.rsplit(".", 1)[0]
        if gcc30:
            headers = root / "usr/include/g++-v3"
        if (headers / "typeinfo").is_file():
            (config,) = headers.glob(
                "*/64/bits/c++config.h" if wide else "*/bits/c++config.h"
            )
            for path in (
                headers,
                config.parent.parent,
                cc.parent / "include",
                root / "usr/include",
            ):
                includes.extend(("-isystem", path))
        tool(
            cc,
            "-quiet",
            *(["-DCORPUS_EARLY_GNU3"] if gcc30 or cc.parent.name == "3.3.5" else []),
            *(["-D__hppa__"] if gcc30 and hppa else []),
            *(["-m64"] if wide else []),
            *(["-DCORPUS_GCC34"] if cc.parent.name == "3.4.4" else []),
            optimization,
            "-fno-inline",
            "-Doverride=",
            *includes,
            *(["-D_CALL_ELF=1"] if wide else []),
            source_name,
            "-o",
            "fixture.s",
        )
        tool(
            root / "usr/bin/as",
            *([] if hppa else ["-a" + bits]),
            "fixture.s",
            "-o",
            "fixture.o",
        )
        tool(
            root / "usr/bin/ld",
            *([] if hppa else ["-m", "elf64ppc" if wide else "elf32ppclinux"]),
            "--eh-frame-hdr",
            "-dynamic-linker",
            f"/{lib.name}/{loader}",
            usr / "crt1.o",
            usr / "crti.o",
            gcc / "crtbegin.o",
            "fixture.o",
            "--start-group",
            stdlib,
            lib / "libm.so.6",
            gcc / "libgcc.a",
            *shared_gcc,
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
            [
                *target,
                *(["-E", "LD_TRACE_LOADED_OBJECTS=1"] if gcc30 else ["--list"]),
                "./fixture",
            ],
            cwd=work,
            text=True,
        )
        for path in (stdlib, *shared_gcc, lib / "libc.so.6"):
            assert str(path) in libraries, libraries
        subprocess.run([*target, "./fixture"], cwd=work, check=True)
        shutil.copyfile(work / "fixture", output)


if __name__ == "__main__":
    main()
