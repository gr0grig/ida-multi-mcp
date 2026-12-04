"""Compile independent native layout oracles and inspect their saved IDBs through MCP."""

import os
from pathlib import Path
import subprocess

import pytest

from cpp_recovery_checks import check_recovery
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify


pytestmark = pytest.mark.skipif(
    not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI"
)
ARM32 = {
    "atfe-thumb-elf": ("CPP_WSL_ATFE", "-mthumb"),
    "gcc-arm32-elf": ("CPP_WSL_ARM32_GXX", "-marm"),
    "gcc-thumb-elf": ("CPP_WSL_ARM32_GXX", "-mthumb"),
    "clang-arm32-elf": ("CPP_WSL_ARM32_CLANG", "-marm"),
    "clang-thumb-elf": ("CPP_WSL_ARM32_CLANG", "-mthumb"),
}

CROSS_ELF = {
    "gcc-sh4-elf": ("SH4", "GXX"),
    "gcc-sh4-elf-stripped": ("SH4", "GXX"),
    "gcc-sh4-elf-O2": ("SH4", "GXX"),
    "gcc64-sh4eb-elf": ("SH4EB", "GXX"),
    "gcc64-sh4eb-elf-stripped": ("SH4EB", "GXX"),
    "gcc64-sh4eb-elf-O2": ("SH4EB", "GXX"),
    "gcc54-sh4-elf": ("SH4_GCC54", "GXX"),
    "gcc54-sh4-elf-stripped": ("SH4_GCC54", "GXX"),
    "gcc54-sh4-elf-O2": ("SH4_GCC54", "GXX"),
    "gcc-hppa-elf": ("HPPA", "GXX"),
    "gcc-hppa-elf-stripped": ("HPPA", "GXX"),
    "gcc-ppc64v1-elf-O2": ("PPC64V1", "GXX"),
    "clang19-ppc64v1-elf-O2": ("PPC64V1", "CLANG"),
    "gcc-ppc64v1-elf": ("PPC64V1", "GXX"),
    "gcc-ppc64v1-elf-pie-stripped": ("PPC64V1", "GXX"),
    "clang19-ppc64v1-elf": ("PPC64V1", "CLANG"),
    "clang19-ppc64v1-elf-stripped": ("PPC64V1", "CLANG"),
    "clang19-riscv64-elf-relative": ("RISCV64", "CLANG"),
    "clang19-riscv64-elf-relative-pie-stripped": ("RISCV64", "CLANG"),
    "clang-riscv64-elf-relative": ("RISCV64", "CLANG"),
    "clang-riscv64-elf-relative-stripped": ("RISCV64", "CLANG"),
    "gcc-riscv64-elf": ("RISCV64", "GXX"),
    "gcc-riscv64-elf-stripped": ("RISCV64", "GXX"),
    "clang-riscv64-elf": ("RISCV64", "CLANG"),
    "clang-riscv64-elf-pie-stripped": ("RISCV64", "CLANG"),
    "gcc-m68k-elf-O2": ("M68K", "GXX"),
    "gcc-m68k-elf": ("M68K", "GXX"),
    "gcc-m68k-elf-word-stripped": ("M68K", "GXX"),
    "clang-m68k-elf": ("M68K", "CLANG"),
    "clang-m68k-elf-stripped": ("M68K", "CLANG"),
    "gcc-mips-elf": ("MIPS", "GXX"),
    "gcc-mipsel-elf": ("MIPSEL", "GXX"),
    "clang-mips-elf": ("MIPS", "CLANG"),
    "clang-mipsel-elf": ("MIPSEL", "CLANG"),
    "gcc-ppc32-elf": ("PPC32", "GXX"),
    "clang-ppc32-elf": ("PPC32", "CLANG"),
    "gcc-mips-elf-stripped": ("MIPS", "GXX"),
    "gcc-mipsel-elf-stripped": ("MIPSEL", "GXX"),
    "gcc-ppc32-elf-stripped": ("PPC32", "GXX"),
}

ANDROID_TARGETS = {
    "x86": ("i686-linux-android", "CPP_WSL_QEMU_I386"),
    "x64": ("x86_64-linux-android", None),
    "arm64": ("aarch64-linux-android", "CPP_WSL_QEMU_ARM64"),
    "thumb": ("armv7a-linux-androideabi", "CPP_WSL_QEMU_ARM32"),
}
ANDROID_CASES = tuple(
    f"android-{arch}-elf{suffix}"
    for arch in ANDROID_TARGETS
    for suffix in ("", "-stripped")
)

CASES = (
    *ARM32,
    *ANDROID_CASES,
    *CROSS_ELF,
    "gcc33-ppc32-elf",
    "gcc33-ppc32-elf-stripped",
    "gcc33-ppc32-elf-O2",
    "gcc34-ppc32-elf",
    "gcc34-ppc32-elf-stripped",
    "gcc30-hppa-elf",
    "gcc30-hppa-elf-stripped",
    "gcc33-hppa-elf",
    "gcc33-hppa-elf-stripped",
    "gcc41-ppc64v1-elf-O2",
    "gcc34-ppc32-elf-O2",
    "gcc41-ppc64v1-elf",
    "gcc41-ppc64v1-elf-stripped",
    "msvc-x86",
    "msvc-x64",
    "vc2005-x86",
    "vc2005-x64",
    "vc2010-x86",
    "vc2010-x64",
    "wdk71-x86",
    "wdk71-x64",
    "open64-424-i386-elf",
    "open64-424-x64-elf",
    "open64-i386-elf",
    "open64-x64-elf",
    "gcc9-elf",
    "gcc48-elf",
    "musl32-elf",
    "arm64-elf",
    "arm64-elf-relative",
    "arm64-elf-relative-stripped",
    "clang-cl-x64",
    "clang-cl23-x64",
    "clang-cl6-x64",
    "clang-cl6-x86",
    "clang-cl39-x64",
    "clang-cl39-x86",
    "clang-cl-x86",
    "clang-cl23-x86",
    "msvc141-x86",
    "msvc141-x64",
    "zig-msvc-x64",
    "msvc-x64-no-rtti",
    "gcc-elf",
    "clang-elf",
    "clang22-x64-elf",
    "clang22-x64-elf-pie-stripped",
    "clang22-x64-elf-no-rtti",
    "clang22-x64-elf-relative-backward",
    "clang22-x64-elf-relative-pie-stripped",
    "clang23-x64-elf",
    "clang23-x64-elf-pie-stripped",
    "clang23-x64-elf-no-rtti",
    "clang23-x64-elf-relative-backward",
    "clang23-x64-elf-relative-pie-stripped",
    "nvhpc26-x64-elf",
    "nvhpc26-x64-elf-pie-stripped",
    "zig017-x64-elf",
    "zig017-x64-elf-pie-stripped",
    "zig017-x64-elf-no-rtti",
    "zig017-x64-elf-relative-backward",
    "zig017-x64-elf-relative-pie-stripped",
    "icpx26-x64-elf",
    "icpx26-x64-elf-pie-stripped",
    "icpx26-x64-elf-no-rtti",
    "icpx26-x64-elf-relative-backward",
    "icpx26-x64-elf-relative-pie-stripped",
    "clang19-x64-elf",
    "clang19-x64-elf-relative-backward",
    "clang19-x64-elf-relative-pie-stripped",
    "clang-x64-elf-relative",
    "clang-x64-elf-relative-pie-stripped",
    "gcc14-elf",
    "gcc15-x64-elf",
    "gcc15-x64-elf-pie-stripped",
    "gcc15-x64-elf-no-rtti",
    "gcc16-x64-elf",
    "gcc16-x64-elf-pie-stripped",
    "gcc16-x64-elf-no-rtti",
    "clang35-elf",
    "clang35-elf-stripped",
    "icc-elf",
    "icx-elf",
    "ibm-xl-elf",
    "gcc-elf-stripped",
    "gcc-elf-no-rtti",
    "gcc-elf-pie",
    "clang-elf-pie-stripped",
    "mingw-x64",
    "mingw-llvm-x86",
    "mingw-llvm-stripped-x86",
    "mingw-llvm-x64",
    "mingw-llvm-stripped-x64",
)


def run(args, cwd, **kwargs):
    proc = subprocess.run(
        args, cwd=cwd, capture_output=True, text=True, timeout=120, **kwargs
    )
    assert proc.returncode == 0, (args, proc.stdout, proc.stderr)
    return proc.stdout


def compile_atfe(src, folder):
    """Use Arm's shipped runtime and micro:bit memory map on an emulated Cortex-M0."""
    for key in ("CPP_WSL_DISTRO", "CPP_WSL_ATFE", "CPP_WSL_QEMU_SYSTEM_ARM"):
        if not os.environ.get(key):
            pytest.skip("set " + key)
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    root = os.environ["CPP_WSL_ATFE"]
    clang = root + "/bin/clang++"
    linker_script = root + "/samples/ldscripts/microbit.ld.in"
    run(
        [
            *wsl,
            clang,
            "-E",
            "-P",
            "-x",
            "c",
            "-DLIBC_LD_FILE=picolibcpp.ld",
            linker_script,
            "-o",
            "microbit.ld",
        ],
        folder,
    )
    source = run([*wsl, "wslpath", "-a", src.as_posix()], folder).strip()
    run(
        [
            *wsl,
            clang,
            "--target=armv6m-none-eabi",
            "-march=armv6m",
            "-mfpu=none",
            "-mfloat-abi=soft",
            "--config=Osize.cfg",
            "-fexceptions",
            "-frtti",
            "-fno-inline",
            "-O1",
            "-nostartfiles",
            "-lcrt0-semihost",
            "-lsemihost",
            "-T",
            "microbit.ld",
            source,
            "-o",
            "fixture.elf",
        ],
        folder,
    )
    run(
        [*wsl, root + "/bin/llvm-objcopy", "-O", "ihex", "fixture.elf", "fixture.hex"],
        folder,
    )
    oracle = run(
        [
            *wsl,
            os.environ["CPP_WSL_QEMU_SYSTEM_ARM"],
            "-M",
            "microbit",
            "-nographic",
            "-chardev",
            "stdio,mux=on,id=stdio0",
            "-semihosting-config",
            "enable=on,chardev=stdio0",
            "-monitor",
            "none",
            "-serial",
            "none",
            "-device",
            "loader,file=fixture.hex",
        ],
        folder,
    )
    return folder / "fixture.elf", oracle


def compile_open64_object(wsl, compiler_key, src, mode, folder):
    src_path = run([*wsl, "wslpath", "-a", src.as_posix()], folder).strip()
    # The 2011 frontend uses 32-bit stat and cannot open Windows-mounted source files.
    stage = """import pathlib, shutil, subprocess, sys, tempfile
source, compiler, mode, headers = sys.argv[1:]
source = pathlib.Path(source)
with tempfile.TemporaryDirectory() as work:
    for name in (source.name, 'corpus.h'):
        shutil.copyfile(source.parent / name, pathlib.Path(work) / name)
    subprocess.run([compiler, mode, '-O1', '-fno-inline', '-Doverride=', *(['-isystem', headers] if headers else []), '-c', source.name, '-o', 'fixture.o'], cwd=work, check=True)
    shutil.copyfile(pathlib.Path(work) / 'fixture.o', 'fixture.o')
"""
    run(
        [
            *wsl,
            "python3",
            "-c",
            stage,
            src_path,
            os.environ[compiler_key],
            mode,
            os.environ.get("CPP_WSL_OPEN64_C_HEADERS", ""),
        ],
        folder,
    )


def compile_android(case, folder, src, *, symbols=False):
    """Run the Android API 24 executable using the NDK's own static C++ and C runtimes."""
    arch = case.split("-")[1]
    triple, emulator = ANDROID_TARGETS[arch]
    required = ["CPP_WSL_DISTRO", "CPP_WSL_ANDROID_NDK_BIN"]
    if emulator:
        required.append(emulator)
    for name in required:
        if not os.environ.get(name):
            pytest.skip("set " + name)
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    bindir = os.environ["CPP_WSL_ANDROID_NDK_BIN"]
    source = run([*wsl, "wslpath", "-a", src.as_posix()], folder).strip()
    run(
        [
            *wsl,
            f"{bindir}/{triple}24-clang++",
            "-O1",
            "-fno-inline",
            *(["-mthumb"] if arch == "thumb" else []),
            "-static",
            "-no-pie",
            source,
            "-o",
            "fixture",
        ],
        folder,
    )
    runner = [os.environ[emulator]] if emulator else []
    output = run([*wsl, *runner, "./fixture"], folder)
    names = {}
    if symbols:
        names = {
            parts[2]: int(parts[0], 16)
            for line in run(
                [*wsl, bindir + "/llvm-nm", "--defined-only", "fixture"], folder
            ).splitlines()
            if len(parts := line.split()) == 3
        }
    if "stripped" in case:
        run([*wsl, bindir + "/llvm-strip", "--strip-all", "fixture"], folder)
    return output, names


def compile_fixture(case, folder, *, src=None, compiler_flags=(), linker_flags=()):
    src = src or FIXTURES / "cpp_artifacts.cpp"
    no_rtti = "no-rtti" in case
    relative_flags = (
        ["-fexperimental-relative-c++-abi-vtables", "-DRELATIVE_VTABLES"]
        if "relative" in case
        else []
    )
    lld = []
    arm64 = case.startswith("arm64-elf")
    if relative_flags and case.startswith("zig017-"):
        if "backward" in case:
            (folder / "layout.ld").write_text(
                "SECTIONS { .rodata : { *(.rodata .rodata.*) } } INSERT AFTER .text;\n"
            )
            lld = ["-Wl,-T,layout.ld"]
    elif relative_flags and not arm64:
        setting = {
            "clang19": "CPP_WSL_LLD19",
            "clang22": "CPP_WSL_LLD22",
            "clang23": "CPP_WSL_LLD23",
            "icpx26": "CPP_WSL_LLD23",
        }.get(case.split("-", 1)[0], "CPP_WSL_LLD")
        if not os.environ.get(setting):
            pytest.skip("set " + setting + " to the LLVM linker path")
        lld = ["--ld-path=" + os.environ[setting]]
        if "backward" in case:
            lld.append(
                "-Wl,--section-start=.text=0x300000,--section-start=.rodata=0x400000"
            )
    if case.startswith("android-"):
        oracle, _ = compile_android(case, folder, src)
        binary = folder / "fixture"
    elif case == "atfe-thumb-elf":
        binary, oracle = compile_atfe(src, folder)
    elif case.startswith("open64-"):
        small = "-i386-" in case
        compiler_key = "CPP_WSL_OPEN64_424" if "-424-" in case else "CPP_WSL_OPEN64"
        keys = ["CPP_WSL_DISTRO", compiler_key]
        if small:
            keys += ["CPP_WSL_MUSL32_CXX", "CPP_WSL_QEMU_I386"]
        for key in keys:
            if not os.environ.get(key):
                pytest.skip("set " + key)
        wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
        compile_open64_object(
            wsl, compiler_key, src, "-m32" if small else "-m64", folder
        )
        linker = [os.environ["CPP_WSL_MUSL32_CXX"], "-static"] if small else ["g++"]
        run([*wsl, *linker, "-no-pie", "fixture.o", "-o", "fixture"], folder)
        runner = [os.environ["CPP_WSL_QEMU_I386"]] if small else []
        oracle = run([*wsl, *runner, "./fixture"], folder)
        binary = folder / "fixture"
    elif case.startswith(
        ("gcc33-ppc32-", "gcc34-ppc32-", "gcc41-ppc64v1-", "gcc33-hppa-", "gcc30-hppa-")
    ):
        wide = "ppc64v1" in case
        hppa = "hppa" in case
        host_qemu = "CPP_WSL_QEMU_HPPA" if hppa else "CPP_WSL_QEMU_PPC32"
        keys = [
            "CPP_WSL_DISTRO",
            {
                "gcc30": "CPP_HPPA_GCC30_ROOT",
                "gcc33": "CPP_HPPA_GCC33_ROOT" if hppa else "CPP_PPC32_GCC33_ROOT",
                "gcc34": "CPP_PPC32_GCC34_ROOT",
                "gcc41": "CPP_PPC64_GCC41_ROOT",
            }[case.split("-")[0]],
            host_qemu,
            "CPP_WSL_QEMU_PPC64V1" if wide else host_qemu,
        ]
        for key in keys:
            if not os.environ.get(key):
                pytest.skip("set " + key)
        distro, root, qemu32, emulator = (os.environ[key] for key in keys)
        wsl = ["wsl", "-d", distro, "--exec"]
        script = run(
            [*wsl, "wslpath", "-a", (FIXTURES / "build_debian_powerpc.py").as_posix()],
            folder,
        ).strip()
        oracle = run(
            [
                *wsl,
                "python3",
                script,
                root,
                qemu32,
                emulator,
                "hppa" if hppa else "64" if wide else "32",
                "stripped" if "stripped" in case else "named",
                "-O2" if case.endswith("-O2") else "-O1",
                src.name,
            ],
            folder,
        )
        binary = folder / "fixture"
    elif case in CROSS_ELF:
        arch, driver = CROSS_ELF[case]
        keys = [
            "CPP_WSL_DISTRO",
            "CPP_WSL_CLANG19"
            if case.startswith("clang19")
            else f"CPP_WSL_{arch}_{driver}",
            f"CPP_WSL_QEMU_{arch}",
            f"CPP_WSL_{arch}_SYSROOT",
        ]
        for key in keys:
            if not os.environ.get(key):
                pytest.skip("set " + key)
        distro, compiler, emulator, sysroot = (os.environ[key] for key in keys)
        wsl = ["wsl", "-d", distro, "--exec"]
        source = run([*wsl, "wslpath", "-a", src.as_posix()], folder).strip()
        flags = {
            "PPC64V1": ["-mabi=elfv1"],
            "PPC32": ["-m32"],
            "M68K": [],
            "HPPA": [],
            "SH4": [],
            "SH4_GCC54": [],
            "SH4EB": ["-static"],
            "RISCV64": ["-mabi=lp64d"],
        }.get(arch, ["-mabi=32"])
        if (arch, driver) == ("RISCV64", "CLANG"):
            flags.append("--target=riscv64-linux-gnu")
        if (arch, driver) == ("PPC64V1", "CLANG"):
            flags.append("--target=powerpc64-linux-gnu")
        if "-word-" in case:
            # 680x0 data pointers can start on a two-byte boundary.
            (folder / "tables.ld").write_text(
                "SECTIONS { .mcp_tables ALIGN(4) + 2 : SUBALIGN(2) { *(.rodata._ZTV*) } } INSERT BEFORE .rodata;"
            )
            flags.extend(["-fdata-sections", "-Wl,-T,tables.ld"])
        optimization = "-O0" if (arch, driver) == ("M68K", "CLANG") else "-O1"
        run(
            [
                *wsl,
                compiler,
                "-O2" if case.endswith("-O2") else optimization,
                "-fno-inline",
                *flags,
                *relative_flags,
                *lld,
                *(
                    ["-fPIE", "-pie", "-DORACLE_PIE"]
                    if "pie" in case
                    else ["-fno-pie"]
                    if arch == "SH4_GCC54"
                    else ["-fno-pie", "-no-pie"]
                ),
                source,
                "-o",
                "fixture",
            ],
            folder,
        )
        oracle = run([*wsl, emulator, "-L", sysroot, "./fixture"], folder)
        binary = folder / "fixture"
        if "stripped" in case:
            if not os.environ.get("CPP_LLVM_BIN"):
                pytest.skip("set CPP_LLVM_BIN for llvm-objcopy")
            run(
                [
                    Path(os.environ["CPP_LLVM_BIN"]) / "llvm-objcopy.exe",
                    "--strip-all",
                    binary,
                ],
                folder,
            )
    elif "elf" in case:
        if not os.environ.get("CPP_WSL_DISTRO"):
            pytest.skip("set CPP_WSL_DISTRO to a WSL distribution with g++ and clang++")
        wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
        src_path = run([*wsl, "wslpath", "-a", src.as_posix()], folder).strip()
        compiler = "clang++" if case.startswith("clang") else "g++"
        family = case.split("-", 1)[0]
        if family in (
            "clang35",
            "clang19",
            "clang22",
            "clang23",
            "nvhpc26",
            "icpx26",
            "zig017",
            "gcc15",
            "gcc16",
        ):
            setting = "CPP_WSL_" + family.upper()
            compiler = os.environ.get(setting)
            if not compiler:
                pytest.skip("set " + setting)
        cross = arm64 or case in ARM32 or case in ("musl32-elf", "ibm-xl-elf")
        if cross or case.startswith(("gcc9", "gcc48", "icc-", "icx-")):
            setting = (
                ARM32[case][0]
                if case in ARM32
                else {
                    "musl32-elf": "CPP_WSL_MUSL32_CXX",
                    "arm64-elf": "CPP_WSL_ARM64_CXX",
                    "gcc9-elf": "CPP_WSL_LEGACY_CXX",
                    "gcc48-elf": "CPP_WSL_GCC48",
                    "ibm-xl-elf": "CPP_WSL_XLC",
                    "icc-elf": "CPP_WSL_ICPC",
                    "icx-elf": "CPP_WSL_ICPX",
                }["arm64-elf" if arm64 else case]
            )
            compiler = os.environ.get(setting)
            if not compiler:
                pytest.skip("set " + setting)
        if case.startswith("gcc14"):
            compiler = os.environ.get("CPP_WSL_EXTRA_CXX")
            if not compiler:
                pytest.skip("set CPP_WSL_EXTRA_CXX to the additional Linux compiler")
        run(
            [
                *wsl,
                compiler,
                "-O1",
                "-Mnoautoinline" if family == "nvhpc26" else "-fno-inline",
                *(
                    ["-march=armv7-a", "-mfpu=vfpv3-d16", ARM32[case][1]]
                    if case in ARM32
                    else []
                ),
                *(["-fPIE", "-DORACLE_PIE"] if "pie" in case else ["-fno-pie"]),
                *relative_flags,
                *(["-fno-rtti"] if no_rtti else []),
                "-c",
                src_path,
                "-o",
                "fixture.o",
            ],
            folder,
        )
        linker = (
            compiler
            if cross
            or relative_flags
            or family
            in ("gcc15", "gcc16", "clang22", "clang23", "icpx26", "nvhpc26", "zig017")
            else "g++"
        )
        intel_lib = (
            os.environ.get("CPP_WSL_INTEL_LIBIRC") if case == "icc-elf" else None
        )
        if case == "icc-elf" and not intel_lib:
            pytest.skip("set CPP_WSL_INTEL_LIBIRC to the ICC static support library")
        run(
            [
                *wsl,
                linker,
                *lld,
                *(["-fPIE"] if family == "nvhpc26" and "pie" in case else []),
                "-pie" if "pie" in case else "-no-pie",
                *(["-static"] if case == "musl32-elf" else []),
                "fixture.o",
                *([intel_lib] if intel_lib else []),
                "-o",
                "fixture",
            ],
            folder,
        )
        runner = []
        if case in ARM32:
            if not os.environ.get("CPP_WSL_QEMU_ARM32") or not os.environ.get(
                "CPP_WSL_ARM32_SYSROOT"
            ):
                pytest.skip("set CPP_WSL_QEMU_ARM32 and CPP_WSL_ARM32_SYSROOT")
            runner = [
                os.environ["CPP_WSL_QEMU_ARM32"],
                "-L",
                os.environ["CPP_WSL_ARM32_SYSROOT"],
            ]
        elif case == "ibm-xl-elf":
            runner = [
                os.environ["CPP_WSL_QEMU_PPC64"],
                "-L",
                os.environ["CPP_WSL_PPC64_SYSROOT"],
            ]
        elif arm64:
            runner = [
                os.environ["CPP_WSL_QEMU_ARM64"],
                "-L",
                os.environ["CPP_WSL_ARM64_SYSROOT"],
            ]
        elif case == "musl32-elf" and os.environ.get("CPP_WSL_QEMU_I386"):
            runner = [os.environ["CPP_WSL_QEMU_I386"]]
        oracle = run([*wsl, *runner, "./fixture"], folder)
        if "stripped" in case:
            run(
                [*wsl, "llvm-strip-18" if arm64 else "strip", "--strip-all", "fixture"],
                folder,
            )
        binary = folder / "fixture"
    elif case in ("vc6-x86", "vc2003-x86"):
        key = "CPP_" + case.split("-")[0].upper()
        if not os.environ.get(key):
            pytest.skip(f"set {key} to the compiler root")
        vc = Path(os.environ[key])
        env = dict(
            os.environ,
            PATH=os.pathsep.join(
                map(
                    str, (vc / "bin", vc.parent / "Common7" / "IDE", os.environ["PATH"])
                )
            ),
            LIB=os.pathsep.join(map(str, (vc / "lib", vc / "PlatformSDK" / "lib"))),
        )
        run(
            [
                vc / "bin" / "cl.exe",
                "/nologo",
                "/GR",
                "/MT",
                "/O1",
                "/Ob0",
                *compiler_flags,
                "/Fefixture.exe",
                src,
                "/link",
                *linker_flags,
            ],
            folder,
            env=env,
        )
        binary = folder / "fixture.exe"
        oracle = run([binary], folder, env=env)
    elif case.startswith(("vc2005-", "vc2010-", "wdk71-")):
        key = "CPP_" + case.split("-")[0].upper()
        if not os.environ.get(key):
            pytest.skip(f"set {key} to the compiler's VC directory")
        vc = Path(os.environ[key])
        target = case.split("-")[1]
        arch = {"x64": "amd64", "x86": "", "ia64": "ia64"}[target]
        crt = vc / "lib" / arch
        tools = vc / "bin" / arch
        sdk_lib = vc / "PlatformSDK" / "lib" / arch
        if case.startswith("vc2010-"):
            tools = vc / "bin" / ("x86_" + arch if arch else "")
            sdk_lib = (
                vc.parents[1]
                / "Microsoft SDKs"
                / "Windows"
                / "v7.1"
                / "Lib"
                / (target if arch else "")
            )
        elif case.startswith("wdk71-"):
            tools = vc / "bin" / "x86" / (arch or "x86")
            crt = vc / "lib" / "Crt" / (arch or "i386")
            sdk_lib = vc / "lib" / "win7" / (arch or "i386")
        env = dict(
            os.environ,
            PATH=str(tools)
            + os.pathsep
            + str(vc.parent / "Common7" / "IDE")
            + os.pathsep
            + str(vc / "bin")
            + os.pathsep
            + os.environ["PATH"],
        )
        run(
            [
                tools / "cl.exe",
                "/nologo",
                "/MT",
                *compiler_flags,
                "/GR",
                "/GS-",
                "/O1",
                "/Ob0",
                "/c",
                "/Fofixture.obj",
                src,
            ],
            folder,
            env=env,
        )
        run(
            [
                tools / "link.exe",
                "/nologo",
                "/manifest:no",
                *linker_flags,
                "/out:fixture.exe",
                "/subsystem:console",
                "/opt:noicf",
                "/libpath:" + str(crt),
                "/libpath:" + str(sdk_lib),
                "fixture.obj",
            ],
            folder,
            env=env,
        )
        binary = folder / "fixture.exe"
        if target == "ia64":
            return binary, {}
        oracle = run([binary], folder, env=env)
    elif case.startswith("mingw"):
        if case.startswith("mingw-llvm"):
            value = os.environ.get("CPP_LLVM_MINGW_BIN")
            if not value:
                pytest.skip("set CPP_LLVM_MINGW_BIN to the LLVM-MinGW bin directory")
            target = "i686" if case.endswith("x86") else "x86_64"
            compiler = Path(value) / f"{target}-w64-mingw32-clang++.exe"
        else:
            value = os.environ.get("CPP_MINGW_CXX")
            if not value:
                pytest.skip("set CPP_MINGW_CXX to MinGW-w64 g++.exe")
            compiler = Path(value)
        env = dict(
            os.environ, PATH=str(compiler.parent) + os.pathsep + os.environ["PATH"]
        )
        run(
            [compiler, "-O1", "-fno-inline", "-static", src, "-o", "fixture.exe"],
            folder,
            env=env,
        )
        binary = folder / "fixture.exe"
        oracle = run([binary], folder, env=env)
        if "stripped" in case:
            run(
                [compiler.parent / "llvm-strip.exe", "--strip-all", binary],
                folder,
                env=env,
            )
    else:
        if not os.environ.get("MSVC_X86_BIN"):
            pytest.skip("set MSVC_X86_BIN to the x86-targeting MSVC binary directory")
        arch = "x86" if case.endswith("x86") else "x64"
        tools = Path(os.environ["MSVC_X86_BIN"])
        if arch == "x64":
            tools = Path(os.environ.get("MSVC_X64_BIN", tools.parent / arch))
        if case.startswith("msvc141"):
            if not os.environ.get("CPP_MSVC141"):
                pytest.skip("set CPP_MSVC141 to the installed v141 toolset root")
            tools = Path(os.environ["CPP_MSVC141"]) / "bin" / ("Host" + arch) / arch
        if case.startswith("clang-cl"):
            key = "CPP_" + case.rsplit("-", 1)[0].replace("-", "_").upper()
            compiler = os.environ.get(key)
            if arch == "x86":
                compiler_flags = ("-m32", *compiler_flags)
            if not compiler:
                pytest.skip(f"set {key} to clang-cl.exe")
        else:
            compiler = tools / "cl.exe"
        if case.startswith("zig"):
            zig = os.environ.get("CPP_ZIG")
            if not zig:
                pytest.skip("set CPP_ZIG to zig.exe")
            run(
                [
                    zig,
                    "c++",
                    "-target",
                    "x86_64-windows-msvc",
                    "-O1",
                    "-fno-inline",
                    "-c",
                    src,
                    "-o",
                    "fixture.obj",
                ],
                folder,
            )
        else:
            run(
                [
                    compiler,
                    "/nologo",
                    "/c",
                    "/GR-" if no_rtti else "/GR",
                    "/GS-",
                    "/MD",
                    *compiler_flags,
                    "/O1",
                    "/Ob0",
                    "/Fofixture.obj",
                    src,
                ],
                folder,
            )
        kit = Path(
            os.environ.get("WindowsSdkDir", r"C:\Program Files (x86)\Windows Kits\10")
        )
        libs = max(
            (
                p
                for p in (kit / "Lib").iterdir()
                if (p / "um" / arch / "kernel32.lib").exists()
            ),
            key=lambda p: tuple(int(n) for n in p.name.split(".")),
        )
        run(
            [
                tools / "link.exe",
                "/nologo",
                "/out:fixture.exe",
                "/subsystem:console",
                "/opt:noicf",
                *linker_flags,
                "/libpath:" + str(tools.parents[2] / "lib" / arch),
                "/libpath:" + str(libs / "um" / arch),
                "/libpath:" + str(libs / "ucrt" / arch),
                "fixture.obj",
                "msvcrt.lib",
                "legacy_stdio_definitions.lib",
            ],
            folder,
        )
        binary = folder / "fixture.exe"
        oracle = run([binary], folder)
    return binary, {
        row[0]: list(map(int, row[1:]))
        for line in oracle.splitlines()
        if (row := line.split())
    }


def check_adjusting_entries(c, native, image, case):
    for label in ("secondary", "shared"):
        table, displacement, target = native[label]
        slot = c.call("cpp_evidence", addr=hex(image + table), limit=1)["slots"][0]
        assert int(slot["target"], 16) == image + target
        assert int(slot["thunk_target"], 16) == image + native[label + "_body"][0]
        if "ppc64v1" in case:
            assert slot["thunk_evidence"] == "ppc64_instructions"
            assert slot["thunk_transfer"] == (
                "call" if case.startswith("clang") else "tail_jump"
            )
        elif "sh4" in case:
            assert (
                slot["thunk_evidence"] == "sh_instructions"
                and slot["thunk_transfer"] == "tail_jump"
            )
        else:
            assert slot["thunk_evidence"] == "riscv_instructions"
        if label == "shared":
            assert slot["this_adjustment"] == 0
            vcall = slot["vcall_offset"]
            width = 4 if "relative_offset" in slot or "sh4" in case else 8
            assert vcall <= -3 * width and vcall % width == 0
            stored = c.python(
                f"import ida_bytes;print(ida_bytes.get_{'dword' if width == 4 else 'qword'}({image + table + vcall}))"
            )
            assert int(stored) - (1 << (width * 8)) == -displacement
        else:
            assert slot["this_adjustment"] == -displacement
            assert "vcall_offset" not in slot


def check_sh_dispatch(c, native, case):
    for name, slot in (("via_left", 0), ("via_right", 1), ("callback_reader", None)):
        events = c.call("cpp_evidence", scope="function", addr=hex(native[name][0]))[
            "observations"
        ]
        expected_count = 2 if name == "via_right" and case == "gcc-sh4-elf-O2" else 1
        assert len(events) == expected_count, events
        for event in events:
            assert event["evidence"] == "sh_register_transfer"
            if slot is None:
                assert event["kind"] == "indirect_call" and event["field_offset"] == 8
                assert "slot_index" not in event and event["transfer"] == "call"
            else:
                assert (
                    event["kind"] == "indirect_member_call"
                    and event["slot_index"] == slot
                )
                assert event["slot_offset"] == 4 * slot
                assert event["transfer"] == (
                    "tail_jump" if case.endswith("-O2") else "call"
                )


def check_m68k_evidence(c, native, case):
    for name, slot in (("via_left", 0), ("via_right", 1)):
        row = c.call("cpp_evidence", addr=hex(native[name][0]), scope="function")
        calls = [o for o in row["observations"] if o["kind"] == "indirect_member_call"]
        assert [(o["slot_index"], o["slot_offset"]) for o in calls] == [
            (slot, slot * 4)
        ]
        assert int(calls[0]["receiver_load"], 16) < int(calls[0]["ea"], 16)
        assert calls[0]["transfer"] == ("tail_jump" if case.endswith("-O2") else "call")
        if case.endswith("-O2") and name == "via_right":
            assert int(calls[0]["fast_path_target"], 16) == native["right_slot"][0]
    callback = c.call(
        "cpp_evidence", addr=hex(native["callback_reader"][0]), scope="function"
    )
    assert callback["recognized"] and not callback["observations"], callback
    if "stripped" not in case:
        vtt = c.call("cpp_evidence", addr="_ZTTN6sample7DiamondE", scope="symbols")
        assert vtt["kind"] == "vtt" and len(vtt["entries"]) > 1, vtt
    if "-word-" in case:
        ea = native["primary"][0]
        page = c.call(
            "cpp_evidence", start=hex(ea - 2), count=2, limit=2, scope="tables"
        )
        assert any(
            int(r["address"], 16) == ea and r["evidence"] == "itanium_rtti"
            for r in page["tables"]
        )


@pytest.mark.parametrize("case", CASES)
def test_cpp_artifacts(case, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture(case, tmp_path)
    saved = tmp_path / "cpp.i64"
    windows = "elf" not in case
    msabi = windows and not case.startswith("mingw")
    arm_mode = (
        "-mthumb"
        if case.startswith("android-thumb-")
        else ARM32.get(case, (None, None))[1]
    )
    code_mask = ~1 if arm_mode else -1
    with live_session(binary, load_exports=False) as c:
        image = (
            int(c.python("import ida_nalt\nprint(ida_nalt.get_imagebase())"))
            if windows or "pie" in case
            else 0
        )
        ea = image + native["primary"][0]
        if "-word-" in case:
            assert ea % 4 == 2, hex(ea)
        if "no-rtti" in case:
            row = c.call("cpp_evidence", addr=hex(ea), include_candidates=True)
            assert row["recognized"] and "rtti" not in row["evidence"], row
            assert not row["bases"] and "class_name" not in row
            assert int(row["slots"][0]["target"], 16) == image + (
                native["primary"][2] & code_mask
            )
        else:
            for label, expected in (
                ("primary", "Gadget"),
                ("secondary", "Gadget"),
                ("diamond", "Diamond"),
                ("shared", "Diamond"),
                ("template", "Box"),
            ):
                address, disp, target = native[label]
                row = c.call("cpp_evidence", addr=hex(image + address))
                assert row["recognized"] and expected in row["class_name"], (
                    case,
                    label,
                    row,
                )
                assert int(row["slots"][0]["target"], 16) == image + (
                    target & code_mask
                )
                if "relative" in case:
                    assert (
                        row["slot_encoding"] == "relative32" and row["slot_stride"] == 4
                    )
                    assert row["slots"][0]["relative_offset"] == target - address
                    if "backward" in case:
                        assert target < address
                    proxy = int(row["rtti_proxy"], 16)
                    assert int(
                        c.python(
                            f"import ida_bytes;print(ida_bytes.get_qword({proxy}))"
                        )
                    ) == int(row["type_descriptor"], 16)
                if "hppa" in case:
                    descriptor, gp = native[label + "_descriptor"]
                    slot = row["slots"][0]
                    assert int(slot["raw_target"], 16) == descriptor + 2
                    assert int(slot["function_descriptor"], 16) == descriptor
                    assert int(slot["global_pointer"], 16) == gp
                if "ppc64v1" in case:
                    descriptor, toc = native[label + "_descriptor"]
                    slot = row["slots"][0]
                    assert int(slot["function_descriptor"], 16) == image + descriptor
                    assert int(slot["toc"], 16) == image + toc
                if case in ARM32:
                    slot = row["slots"][0]
                    assert int(slot["raw_target"], 16) == target
                    assert slot["instruction_set"] == ("thumb" if target & 1 else "arm")
                    if label == "primary":
                        assert bool(target & 1) == (arm_mode == "-mthumb")
                assert row["vfptr_offset"] == disp
                assert row["base_count"] == len(row["bases"])
                if label == "primary":
                    for base in ("Left", "Right"):
                        assert any(base in b["name"] for b in row["bases"])
                if label == "diamond":
                    assert any("Shared" in b["name"] for b in row["bases"]), row
                    assert any(
                        b.get("pdisp", -1) >= 0 or b.get("virtual")
                        for b in row["bases"]
                    )
            if case.startswith(("gcc30-", "gcc33-")):
                mixed = c.call("cpp_evidence", addr=hex(native["mixed"][0]))
                assert mixed["hierarchy_attributes"] == 12
                assert [
                    (b["name"].split("::")[-1], b["public"]) for b in mixed["bases"][1:]
                ] == [("Left", True), ("Right", False)]
            abstract = c.call("cpp_evidence", addr=hex(image + native["abstract"][0]))
            assert abstract["recognized"] and "Abstract" in abstract["class_name"], (
                abstract
            )
            if native["abstract"][2] == 0:
                assert (
                    abstract["slots"][0]["role"] == "null_slot"
                    and abstract["slots"][0]["target"] is None
                )
            assert len(abstract["slots"]) >= 2, abstract
            # Reconstruct the native complete object's pointer-sized words at an isolated IDB address.
            if windows:
                width, byte_order = (4 if case.endswith("x86") else 8), "little"
            else:
                with binary.open("rb") as stream:
                    ident = stream.read(6)
                assert ident[:4] == b"\x7fELF"
                width = {1: 4, 2: 8}[ident[4]]
                byte_order = {1: "little", 2: "big"}[ident[5]]
            obj = 0x30000000
            words = [(image + value) % (1 << (width * 8)) for value in native["object"]]
            blob = b"".join(v.to_bytes(width, byte_order) for v in words)
            c.python(f"""import ida_segment, ida_bytes
assert ida_segment.add_segm(0, {obj}, {obj + 0x1000}, 'native_object', 'DATA')
ida_bytes.put_bytes({obj}, {blob!r})
""")
            layout = c.call(
                "cpp_evidence",
                addr=hex(image + native["diamond"][0]),
                object_addr=hex(obj),
            )
            shared = [b for b in layout["bases"] if "Shared" in b["name"]]
            assert shared and all(
                b["object_offset"] == native["shared"][1] for b in shared
            ), layout
            if msabi:
                assert all(
                    int(b["vbtable_entry"], 16) == int(b["vbtable"], 16) + b["vdisp"]
                    for b in shared
                )
            first_target = image + (native["primary"][2] & code_mask)
            c.python(f"""import ida_name
assert ida_name.set_name({first_target}, 'restored_sample_left', ida_name.SN_NOWARN)
""")
            assert (
                c.call("cpp_evidence", addr=hex(ea))["slots"][0]["name"]
                == "restored_sample_left"
            )
            first = c.call("cpp_evidence", addr=hex(ea), limit=1)
            assert first["next_offset"] == 1
            rest = c.call("cpp_evidence", addr=hex(ea), limit=1, offset=1)
            assert rest["slots"][0]["index"] == 1 and rest["bases"][0]["index"] == 1
        observed = c.call(
            "cpp_evidence", scope="function", addr=hex(image + native["via_left"][0])
        )
        assert any(
            o["kind"] == "indirect_member_call" for o in observed["observations"]
        ), observed
        if "ppc64v1" in case:
            for name, index in (("via_left", 0), ("via_right", 1)):
                call = c.call(
                    "cpp_evidence", scope="function", addr=hex(image + native[name][0])
                )
                assert (
                    int(call["analyzed_address"], 16)
                    == image + native[name + "_code"][0]
                )
                assert [
                    (r.get("slot_index"), r.get("slot_offset"))
                    for r in call["observations"]
                    if r["kind"] == "indirect_member_call"
                ] == [(index, index * 8)], call
        if "hppa" in case:
            for label, slot in (
                ("via_left", 0),
                ("via_right", 1),
                ("callback_reader", None),
            ):
                result = c.call(
                    "cpp_evidence", scope="function", addr=hex(native[label][0])
                )
                (call,) = result["observations"]
                assert (
                    call["evidence"] == "hppa_plabel_call"
                    and call.get("slot_index") == slot
                )
                assert call["kind"] == (
                    "indirect_call" if slot is None else "indirect_member_call"
                )
        if "relative" in case:
            if "stripped" not in case:
                vtt = c.call(
                    "cpp_evidence", scope="symbols", addr="_ZTTN6sample7DiamondE"
                )
                assert [int(r["address_point"], 16) for r in vtt["entries"]] == [
                    image + native[f"vtt{i}"][0] for i in range(7)
                ], vtt
                for symbol, label in (
                    ("_ZTVN6sample7DiamondE", "vtt0"),
                    ("_ZTCN6sample7DiamondE0_NS_6BranchE", "vtt1"),
                ):
                    group = c.call("cpp_evidence", scope="symbols", addr=symbol)
                    assert (
                        int(group["address_point"], 16) == image + native[label][0]
                        and group["slot_encoding"] == "relative32"
                    )
                descriptor = c.call(
                    "cpp_evidence", scope="symbols", addr="_ZTIN6sample6GadgetE"
                )
                assert (
                    "Gadget" in descriptor["class_name"]
                    and descriptor["base_count"] == 3
                )
            for decoy in ("separate_bases", "separate_fields"):
                unrelated = c.call(
                    "cpp_evidence",
                    scope="function",
                    addr=hex(image + native[decoy][0]),
                )
                assert all(
                    r.get("slot_encoding") != "relative32"
                    for r in unrelated["observations"]
                ), unrelated
            # Range discovery must cover four-byte boundaries on ELF64.
            secondary = image + native["secondary"][0]
            nearby = c.call(
                "cpp_evidence", scope="tables", start=hex(secondary - 2), count=2
            )
            assert any(
                r["address"] == hex(secondary) and r["slot_encoding"] == "relative32"
                for r in nearby["tables"]
            )
            for name, index in (("via_left", 0), ("via_right", 1)):
                obs = c.call(
                    "cpp_evidence", scope="function", addr=hex(image + native[name][0])
                )
                assert [
                    (r["slot_index"], r["slot_offset"])
                    for r in obs["observations"]
                    if r.get("slot_encoding") == "relative32"
                ] == [(index, index * 4)], obs
        decoy = c.call("cpp_evidence", addr=hex(image + native["handlers"][0]))
        assert not decoy["recognized"], decoy
        page = c.call(
            "cpp_evidence", start=hex(ea), count=1, limit=1, include_candidates=True
        )
        assert (
            page["tables"][0]["address"] == hex(ea) and int(page["next_start"], 16) > ea
        )
        if "sh4" in case:
            check_sh_dispatch(c, native, case)
        if "m68k" in case:
            check_m68k_evidence(c, native, case)
        if any(arch in case for arch in ("riscv64", "ppc64v1", "sh4")):
            check_adjusting_entries(c, native, image, case)
        check_recovery(
            c, decompiler=not any(p in case for p in ("m68k", "hppa", "sh4"))
        )
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        if "sh4" in case:
            check_sh_dispatch(c, native, case)
        if "m68k" in case:
            check_m68k_evidence(c, native, case)
        if any(arch in case for arch in ("riscv64", "ppc64v1", "sh4")):
            check_adjusting_entries(c, native, image, case)
        check_recovery(
            c,
            reopen=True,
            decompiler=not any(p in case for p in ("m68k", "hppa", "sh4")),
        )
        after = c.call("cpp_evidence", addr=hex(ea), include_candidates=True)
        assert after["recognized"] and int(after["slots"][0]["target"], 16) == image + (
            native["primary"][2] & code_mask
        )
        if "no-rtti" not in case:
            assert after["slots"][0]["name"] == "restored_sample_left"
            layout = c.call(
                "cpp_evidence",
                addr=hex(image + native["shared"][0]),
                object_addr=hex(obj),
            )
            assert all(
                b["object_offset"] == native["shared"][1]
                for b in layout["bases"]
                if "Shared" in b["name"]
            )


@pytest.mark.parametrize(
    "case",
    ["gcc-sh4-elf-stripped", "gcc54-sh4-elf-stripped", "gcc64-sh4eb-elf-stripped"],
)
def test_sh4_register_and_thunk_evidence(case, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture(case, tmp_path)
    with live_session(binary, load_exports=False) as c:

        def events():
            return c.call(
                "cpp_evidence", addr=hex(native["via_left"][0]), scope="function"
            )["observations"]

        def slot():
            return c.call(
                "cpp_evidence", addr=hex(native["shared"][0]), scope="tables", limit=1
            )["slots"][0]

        (before,) = events()
        call = int(before["ea"], 16)

        def patch(ea, old, new):
            c.python(
                f"import ida_bytes; assert ida_bytes.get_word({ea}) == {old}; ida_bytes.patch_word({ea}, {new})"
            )

        # The branch latches r0 before the delay slot but passes r4 after it.
        patch(call + 2, 0x0009, 0xE000)
        assert events() == [before]
        patch(call + 2, 0xE000, 0xE400)
        assert events() == []
        patch(call + 2, 0xE400, 0x0009)
        patch(call, 0x400B, 0x450B)  # jsr @r5, which never received the slot
        assert events() == []

        row = slot()
        assert row["thunk_evidence"] == "sh_instructions" and row["vcall_offset"] == -12
        entry = int(row["target"], 16)
        patch(entry + 6, 0x340C, 0x350C)  # adjust r5 instead of this
        assert "thunk_evidence" not in slot()
        patch(entry + 6, 0x350C, 0x340C)
        patch(entry + 12, 0x0009, 0xE400)
        assert "thunk_evidence" not in slot()

        # An explicitly queried callback may be code without an IDA function.
        reader = native["callback_reader"][0]
        existed = c.python(
            f"import ida_funcs; print(ida_funcs.get_func({reader}) is not None)"
        )
        callback = c.call("cpp_evidence", addr=hex(reader), scope="function")
        assert callback["observations"][0]["field_offset"] == 8
        if existed == "False":
            assert callback["function_bounds_evidence"] == "referenced_code"
        assert (
            c.python(
                f"import ida_funcs; print(ida_funcs.get_func({reader}) is not None)"
            )
            == existed
        )


@pytest.mark.parametrize(
    "case",
    ["gcc30-hppa-elf-stripped", "gcc33-hppa-elf-stripped", "gcc-hppa-elf-stripped"],
)
def test_hppa_rejects_damaged_plabel_and_helper(case, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture(case, tmp_path)
    descriptor, gp = native["primary_descriptor"]
    table, _, code = native["primary"]
    with live_session(binary, load_exports=False) as c:

        def method():
            return c.call("cpp_evidence", scope="tables", addr=hex(table), limit=1)

        slot = method()["slots"][0]
        assert slot["target"] == hex(code) and slot["global_pointer"] == hex(gp)
        fn = c.call("cpp_evidence", scope="function", addr=hex(native["via_left"][0]))
        (call,) = fn["observations"]
        assert call["slot_index"] == 0
        if case.startswith("gcc30-"):
            td = int(method()["type_descriptor"], 16)
            reloc = int(
                c.python(f"""import ida_bytes
from ida_multi_mcp.ida_mcp.cpp_elf_copy import dynamic_image
_, tags, mapped = dynamic_image((15,))
size = tags[8]
start = mapped(tags[7], size)
r, = [a for a in range(start, start + size, 12) if ida_bytes.get_dword(a) == {td}]
assert ida_bytes.get_byte(r + 7) == 1 and ida_bytes.get_dword(r + 8) == 8
print(r)""")
            )
            c.python(f"ida_bytes.patch_dword({reloc + 8}, 4)")
            assert method().get("evidence") != "itanium_rtti"
            c.python(f"ida_bytes.patch_dword({reloc + 8}, 8)")
            assert method()["evidence"] == "itanium_rtti"
        helper = int(call["helper"], 16)
        c.python(
            f"import ida_bytes; ida_bytes.patch_byte({helper}, ida_bytes.get_byte({helper}) ^ 1)"
        )
        assert not c.call(
            "cpp_evidence", scope="function", addr=hex(native["via_left"][0])
        )["observations"]

        if case.startswith(("gcc30-", "gcc33-")):
            # Preserve the IDA-resolved word and change only the ELF relocation type.
            c.python(f"""import ida_bytes
from ida_multi_mcp.ida_mcp.cpp_elf_copy import dynamic_image
_, tags, mapped = dynamic_image((15,))
size = tags[2]
start = mapped(tags[23], size)
places = [a for a in range(start, start + size, 12) if ida_bytes.get_dword(a) == {descriptor}]
assert len(places) == 1 and ida_bytes.get_byte(places[0] + 7) == 129
ida_bytes.patch_byte(places[0] + 7, 0)""")
        else:
            c.python(f"ida_bytes.patch_dword({descriptor + 4}, {gp + 4})")
        assert not method()["recognized"]


def test_ppc64v1_rejects_damaged_descriptor(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture("clang19-ppc64v1-elf-stripped", tmp_path)
    table, _, code = native["primary"]
    descriptor, toc = native["primary_descriptor"]
    with live_session(binary, load_exports=False) as c:

        def detail():
            return c.call("cpp_evidence", addr=hex(table), scope="tables", limit=1)

        assert detail()["slots"][0]["target"] == hex(code)
        for field, wrong, valid in (
            (descriptor, table, code),
            (descriptor, code + 2, code),
            (descriptor + 8, 0, toc),
            (table, descriptor + 1, descriptor),
        ):
            c.python(f"import ida_bytes; ida_bytes.patch_qword({field}, {wrong})")
            assert not detail()["recognized"]
            c.python(f"import ida_bytes; ida_bytes.patch_qword({field}, {valid})")
        assert detail()["slots"][0]["function_descriptor"] == hex(descriptor)


def test_ppc64v1_call_requires_matching_toc(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture("gcc-ppc64v1-elf-O2", tmp_path)
    descriptor = native["via_right"][0]
    entry = native["via_right_code"][0]
    with live_session(binary, load_exports=False) as c:

        def slots():
            row = c.call("cpp_evidence", addr=hex(descriptor), scope="function")
            return [
                r.get("slot_index")
                for r in row["observations"]
                if r["kind"] == "indirect_member_call"
            ]

        assert slots() == [1]
        toc = int(
            c.python(f"""import idautils, ida_bytes
loads = [i for i in idautils.FuncItems({entry}) if ida_bytes.get_dword(i) & 0xFFE0FFFF == 0xE8400008]
assert len(loads) == 1, loads
print(loads[0])""")
        )
        word = int(c.python(f"import ida_bytes;print(ida_bytes.get_dword({toc}))"))
        c.python(f"import ida_bytes;ida_bytes.patch_dword({toc}, {word ^ (1 << 16)})")
        assert slots() == []
        c.python(f"import ida_bytes;ida_bytes.patch_dword({toc}, {word})")
        assert slots() == [1]


def test_ppc64v1_thunk_requires_restored_stack(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture("clang19-ppc64v1-elf-stripped", tmp_path)
    table, _, entry = native["shared"]
    with live_session(binary, load_exports=False) as c:

        def slot():
            return c.call("cpp_evidence", addr=hex(table), limit=1)["slots"][0]

        assert slot()["thunk_transfer"] == "call"
        restore = int(
            c.python(f"""import idautils, ida_bytes
adds = [i for i in idautils.FuncItems({entry}) if ida_bytes.get_dword(i) >> 16 == 0x3821]
assert len(adds) == 1, adds
print(adds[0])""")
        )
        word = int(c.python(f"import ida_bytes;print(ida_bytes.get_dword({restore}))"))
        c.python(f"import ida_bytes;ida_bytes.patch_dword({restore}, {word + 16})")
        assert "thunk_evidence" not in slot()
        c.python(f"import ida_bytes;ida_bytes.patch_dword({restore}, {word})")
        assert slot()["thunk_evidence"] == "ppc64_instructions"


def test_relative_table_requires_rtti_proxy(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture("clang-riscv64-elf-relative-stripped", tmp_path)
    table = native["primary"][0]
    with live_session(binary, load_exports=False) as c:
        original = c.call("cpp_evidence", addr=hex(table))
        assert original["slot_encoding"] == "relative32"
        ref = table - 4
        delta = int(original["rtti_proxy"], 16) - table
        for wrong in (0, delta + 1, int(original["type_descriptor"], 16) - table):
            c.python(
                f"import ida_bytes;ida_bytes.patch_dword({ref}, {wrong & 0xFFFFFFFF})"
            )
            assert not c.call("cpp_evidence", addr=hex(table))["recognized"]
        c.python(f"ida_bytes.patch_dword({ref}, {delta & 0xFFFFFFFF})")
        assert (
            c.call("cpp_evidence", addr=hex(table))["rtti_proxy"]
            == original["rtti_proxy"]
        )


def test_riscv_thunk_requires_receiver_chain(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture("gcc-riscv64-elf-stripped", tmp_path)
    table, _, entry = native["shared"]
    with live_session(binary, load_exports=False) as c:

        def slot():
            return c.call("cpp_evidence", addr=hex(table), limit=1)["slots"][0]

        assert slot()["thunk_evidence"] == "riscv_instructions"
        # Change only the second load's base register. The vcall offset and tail jump survive.
        load = int(c.python(f"import idc;print(idc.next_head({entry}))"))
        word = int(c.python(f"import ida_bytes;print(ida_bytes.get_dword({load}))"))
        assert word & 0x707F == 0x3003  # RV64 LD
        c.python(f"ida_bytes.patch_dword({load}, {word ^ (1 << 15)})")
        damaged = slot()
        assert "thunk_evidence" not in damaged and "vcall_offset" not in damaged
        c.python(f"ida_bytes.patch_dword({load}, {word})")
        assert slot()["thunk_evidence"] == "riscv_instructions"


def test_m68k_copy_relocation(tmp_path, monkeypatch):
    """ELF and IDA must agree on the source of the runtime class_type_info vptr."""
    import struct

    binary, native = compile_fixture("gcc-m68k-elf", tmp_path)
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    rela = run(wsl + ["readelf", "-rW", "fixture"], tmp_path)
    name = "_ZTVN10__cxxabiv117__class_type_infoE"
    (entry,) = [
        line.split()
        for line in rela.splitlines()
        if name in line and "R_68K_COPY" in line
    ]
    target, info = (int(value, 16) for value in entry[:2])
    pattern = struct.pack(">III", target, info, 0)
    blob = binary.read_bytes()
    assert blob.count(pattern) == 1
    file_offset = blob.index(pattern)
    ea = hex(native["primary"][0])
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary, load_exports=False) as c:
        relocation = int(
            c.python(
                f"import ida_loader\nprint(ida_loader.get_fileregion_ea({file_offset}))"
            )
        )
        c.python(
            f"import ida_name, ida_bytes\nassert ida_name.set_name({target}, 'unrelated_storage', ida_name.SN_NOWARN)"
        )
        assert (
            c.call("cpp_evidence", addr=ea, scope="tables")["evidence"]
            == "itanium_rtti"
        )
        # Preserve the symbol index and target, but remove the copy relocation type.
        c.python(f"ida_bytes.put_dword({relocation + 4}, {info & ~255})")
        bad = c.call("cpp_evidence", addr=ea, scope="tables")
        assert not bad.get("bases") and bad.get("evidence") != "itanium_rtti", bad
        c.python(f"ida_bytes.put_dword({relocation + 4}, {info})")
        assert (
            c.call("cpp_evidence", addr=ea, scope="tables")["evidence"]
            == "itanium_rtti"
        )


@pytest.mark.parametrize("target", ["x86_64-apple-macos10.15", "arm64-apple-macos11"])
def test_macho_cpp_evidence(target, tmp_path, monkeypatch):
    """Use the Mach-O symbol table and decoded native relocations as the independent oracle."""
    if not os.environ.get("CPP_LLVM_BIN"):
        pytest.skip("set CPP_LLVM_BIN to LLVM with clang++, ld64.lld and llvm-nm")
    tools = Path(os.environ["CPP_LLVM_BIN"])
    src = FIXTURES / "cpp_artifacts.cpp"
    binary = tmp_path / "fixture.dylib"
    run(
        [
            tools / "clang++.exe",
            "-target",
            target,
            "-O1",
            "-fno-inline",
            "-fuse-ld=lld",
            "-dynamiclib",
            "-nostdlib",
            "-Wl,-undefined,dynamic_lookup",
            src,
            "-o",
            binary,
        ],
        tmp_path,
    )
    symbols = {}
    for line in run([tools / "llvm-nm.exe", "-n", binary], tmp_path).splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbols[fields[2]] = int(fields[0], 16)
    group = symbols["__ZTVN6sample6GadgetE"]
    target_ea = symbols["__ZN6sample6Gadget4leftEv"]
    td = symbols["__ZTIN6sample6GadgetE"]
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    saved = tmp_path / "macho.i64"

    def verify(client):
        image = int(client.python("import ida_nalt\nprint(ida_nalt.get_imagebase())"))
        row = client.call("cpp_evidence", addr=hex(image + group + 16))
        assert row["recognized"] and row["evidence"] == "itanium_rtti", row
        assert int(row["slots"][0]["target"], 16) == image + target_ea
        assert int(row["type_descriptor"], 16) == image + td
        assert row["class_name"] == "sample::Gadget"
        assert [(b["name"], b["offset"]) for b in row["bases"][1:]] == [
            ("sample::Left", 0),
            ("sample::Right", 8),
        ]
        vtt = symbols["__ZTTN6sample7DiamondE"]
        vt = client.call("cpp_evidence", addr=hex(image + vtt), scope="symbols")
        assert vt["kind"] == "vtt" and len(vt["entries"]) > 1, vt

    with live_session(binary, load_exports=False) as c:
        verify(c)
        check_recovery(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        check_recovery(c, reopen=True)
        verify(c)


@pytest.mark.parametrize("arch", ["x86", "amd64"])
def test_historical_vc80_runtime(arch, tmp_path, monkeypatch):
    """Analyze the original shipped runtime, compared with its PE export directory."""
    if not os.environ.get("CPP_VC2005") or not os.environ.get("CPP_LLVM_BIN"):
        pytest.skip("set CPP_VC2005 and CPP_LLVM_BIN to inspect the historical runtime")
    import re
    import shutil

    runtime = (
        Path(os.environ["CPP_VC2005"])
        / "redist"
        / arch
        / "Microsoft.VC80.CRT"
        / "msvcr80.dll"
    )
    binary = tmp_path / runtime.name
    shutil.copyfile(runtime, binary)
    exports = run(
        [
            Path(os.environ["CPP_LLVM_BIN"]) / "llvm-readobj.exe",
            "--coff-exports",
            binary,
        ],
        tmp_path,
    )
    rva = int(
        re.search(r"Name: \?\?_7bad_cast@std@@6B@\s+RVA: (0x[0-9A-Fa-f]+)", exports)[1],
        16,
    )
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary, load_exports=False) as c:
        base = int(c.python("import ida_nalt\nprint(ida_nalt.get_imagebase())"))
        row = c.call("cpp_evidence", addr=hex(base + rva))
        assert (
            row["evidence"] == "msvc_rtti" and row["class_name"] == "std::bad_cast"
        ), row
        assert [(b["name"], b["parent"]) for b in row["bases"]] == [
            ("std::bad_cast", None),
            ("std::exception", 0),
        ]
        assert row["slots"][0]["function_start"]


@pytest.mark.parametrize("case", ["msvc-x64", "gcc-elf"])
def test_cpp_symbol_pages_and_invalid_links(case, tmp_path, monkeypatch):
    binary, native = compile_fixture(case, tmp_path)
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary, load_exports=False) as c:
        image = (
            int(c.python("import ida_nalt\nprint(ida_nalt.get_imagebase())"))
            if case.startswith("msvc")
            else 0
        )
        ea = image + native["primary"][0]
        table = c.call("cpp_evidence", addr=hex(ea))
        if case.startswith("msvc"):
            fields = {
                "locator": "complete_object_locator",
                "hierarchy": "class_hierarchy",
                "base_array": "base_array",
            }
            for key, kind in fields.items():
                detail = c.call("cpp_evidence", addr=table[key], scope="symbols")
                assert detail["kind"] == kind and detail["bases"] == table["bases"], (
                    detail
                )
            damage = int(table["locator"], 16) + 20
            width = 4
        else:
            detail = c.call(
                "cpp_evidence", addr=table["type_descriptor"], scope="symbols"
            )
            assert detail["kind"] == "type_info" and detail["bases"] == table["bases"]
            damage = int(table["type_descriptor"], 16) + 24
            width = 8
            made = c.call(
                "cpp_evidence", addr=hex(image + native["make"][0]), scope="function"
            )
            assert any(r["kind"] == "operator_new" for r in made["observations"]), made
            assert any(
                r["kind"] == "constructor" and r.get("storage") == "new_result"
                for r in made["observations"]
            ), made
        ptr = table["type_descriptor"]
        page = c.call("cpp_evidence", scope="symbols", start=ptr, count=1, limit=1)
        assert page["symbols"][0]["address"] == ptr and page["next_start"].startswith(
            "symbols:"
        )
        assert all(
            int(r["address"], 16) > int(ptr, 16)
            for r in c.call("cpp_evidence", start=page["next_start"], limit=1)[
                "symbols"
            ]
        )
        old = bytes.fromhex(
            c.python(
                f"import ida_bytes\nprint(ida_bytes.get_bytes({damage},{width}).hex())"
            )
        )
        # Break the MSVC rev1 self reference, or introduce a cycle in an Itanium base edge.
        invalid = (
            b"\0" * width
            if case.startswith("msvc")
            else int(ptr, 16).to_bytes(width, "little")
        )
        c.python(f"import ida_bytes\nida_bytes.put_bytes({damage},{invalid!r})")
        bad = c.call("cpp_evidence", addr=hex(ea))
        assert not bad.get("bases") and bad.get("evidence") not in (
            "msvc_rtti",
            "itanium_rtti",
        ), bad
        c.python(f"import ida_bytes\nida_bytes.put_bytes({damage},{old!r})")
        assert c.call("cpp_evidence", addr=hex(ea))["bases"] == table["bases"]


def test_historical_gnu_runtime(tmp_path, monkeypatch):
    """Use ELF dynamic symbols in the original Ubuntu libstdc++ 6.0.18 as an oracle."""
    if not os.environ.get("CPP_WSL_HISTORIC_LIB") or not os.environ.get(
        "CPP_WSL_DISTRO"
    ):
        pytest.skip(
            "set CPP_WSL_HISTORIC_LIB to the historic libstdc++.so and CPP_WSL_DISTRO"
        )
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    binary = tmp_path / "runtime.so"
    run([*wsl, "cp", os.environ["CPP_WSL_HISTORIC_LIB"], binary.name], tmp_path)
    names = {}
    for line in run(
        [*wsl, "nm", "-D", "--defined-only", binary.name], tmp_path
    ).splitlines():
        fields = line.split()
        if len(fields) == 3:
            names[fields[2].split("@")[0]] = int(fields[0], 16)
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    with live_session(binary, load_exports=False) as c:
        base = int(c.python("import ida_nalt\nprint(ida_nalt.get_imagebase())"))
        row = c.call("cpp_evidence", addr=hex(base + names["_ZTVSt8bad_cast"] + 16))
        assert (
            row["class_name"] == "std::bad_cast" and row["evidence"] == "itanium_rtti"
        ), row
        assert [(b["name"], b["parent"]) for b in row["bases"]] == [
            ("std::bad_cast", None),
            ("std::exception", 0),
        ]
        integer = c.call(
            "cpp_evidence", addr=hex(base + names["_ZTIi"]), scope="symbols"
        )
        assert integer["type_kind"] == "fundamental" and integer["raw_name"] == "i", (
            integer
        )
        pointer = c.call(
            "cpp_evidence", addr=hex(base + names["_ZTIPKi"]), scope="symbols"
        )
        assert pointer["type_kind"] == "pointer" and pointer["qualifier_flags"] & 1
        assert int(pointer["pointee"], 16) == base + names["_ZTIi"]


def compile_ti_fixture(endian, tmp_path, *, exceptions=False):
    root = os.environ.get("CPP_WSL_TI_C6000")
    if not root or not os.environ.get("CPP_WSL_DISTRO"):
        pytest.skip("set CPP_WSL_TI_C6000 and CPP_WSL_DISTRO")
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    cl = wsl + [root + "/bin/cl6x", "--silicon_version=6600", "--abi=eabi"]
    cl.append("--endian=" + endian)
    runtime = "rts6600e_elf.lib" if endian == "big" else "rts6600_elf.lib"
    source = "arm_exceptions.cpp" if exceptions else "ti_c6000.cpp"
    options = ["--rtti", "--include_path=" + root + "/include"]
    if exceptions:
        options.extend(["--exceptions", "--extern_c_can_throw", "--keep_asm"])
        runtime = runtime.replace(".lib", "_eh.lib")
    for name in (source, "corpus.h"):
        (tmp_path / name).write_bytes((FIXTURES / name).read_bytes())
    (tmp_path / "layout.cmd").write_text(
        "MEMORY { RAM: o=0x10000 l=0x200000 }\nSECTIONS { .text > RAM }\n"
    )
    run(cl + options + ["--compile_only", source], tmp_path)
    run(
        cl
        + [
            "--run_linker",
            Path(source).stem + ".obj",
            "layout.cmd",
            "--ram_model",
            "--entry_point=main",
            "--disable_auto_rts",
            "--unused_section_elimination=off",
            "--library=" + root + "/lib/" + runtime,
            "--output_file=fixture.out",
        ],
        tmp_path,
    )
    rows = []
    for line in run(
        wsl + ["readelf", "--wide", "--syms", "fixture.out"], tmp_path
    ).splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[0].removesuffix(":").isdigit():
            rows.append((fields[-1], int(fields[1], 16), int(fields[2], 0)))
    return rows


@pytest.mark.parametrize("endian", ["little", "big"])
def test_ti_c6000_elf(endian, tmp_path, monkeypatch):
    """Compare TI's linked method pointers and secondary thunk with ELF symbols."""
    symbols = {name: ea for name, ea, _ in compile_ti_fixture(endian, tmp_path)}
    group = symbols["_ZTV4Both"]
    td = symbols["_ZTI4Both"]
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))

    def verify(c):
        cursor = ""
        discovered = set()
        while True:
            page = c.call(
                "cpp_evidence", scope="tables", start=cursor, count=4096, limit=100
            )
            discovered.update(
                int(r["address"], 16)
                for r in page["tables"]
                if r.get("class_name") == "Both"
            )
            following = page["next_start"]
            if not following:
                break
            assert int(following, 16) > int(cursor or "0", 16)
            cursor = following
        assert {group + 8, group + 24} <= discovered
        for offset, vfptr, targets in [
            (8, 0, ["_ZN4Both1fEv", "_ZN4Both1gEv"]),
            (24, 4, ["_ZThn4_N4Both1gEv"]),
        ]:
            row = c.call("cpp_evidence", addr=hex(group + offset), scope="tables")
            assert row["evidence"] == "itanium_rtti" and row["class_name"] == "Both", (
                row
            )
            assert (
                row["vfptr_offset"] == vfptr and int(row["type_descriptor"], 16) == td
            )
            assert [(b["name"], b["offset"]) for b in row["bases"][1:]] == [
                ("Left", 0),
                ("Right", 4),
            ]
            assert [int(s["target"], 16) for s in row["slots"][: len(targets)]] == [
                symbols[n] for n in targets
            ]
        assert not c.call(
            "cpp_evidence", addr=hex(symbols["dispatch"]), scope="tables"
        ).get("recognized")

    with live_session(tmp_path / "ti_c6000.obj", load_exports=False) as c:
        group_ea = int(
            c.python("import ida_name\nprint(ida_name.get_name_ea(0, '_ZTV4Both'))")
        )
        assert (
            c.call("cpp_evidence", addr=hex(group_ea), scope="symbols").get("kind")
            == "vtable_group"
        )
        assert not c.call("cpp_evidence", addr=hex(group_ea + 8), scope="tables").get(
            "bases"
        )

    saved = tmp_path / "ti.i64"
    with live_session(tmp_path / "fixture.out", load_exports=False) as c:
        verify(c)
        check_recovery(c, decompiler=False)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        verify(c)
        check_recovery(c, reopen=True, decompiler=False)
        asm = c.call("disasm", addr=hex(symbols["corpus_read"]), max_instructions=1)[
            "asm"
        ]
        assert asm.get("return_type") == "int" and len(asm.get("arguments", [])) == 2, (
            asm
        )
        assert "McpPacket" in asm["arguments"][0]["type"]
        c.python(f"import ida_bytes\nida_bytes.put_dword({td + 16}, {td})")
        bad = c.call("cpp_evidence", addr=hex(group + 8), scope="tables")
        assert bad.get("evidence") != "itanium_rtti" and not bad.get("bases"), bad


@pytest.mark.parametrize("endian", ["little", "big"])
def test_ti_c6000_exceptions(endian, tmp_path, monkeypatch):
    """Match unwind ranges, RTTI and landing pads with unmodified TI assembler output."""
    import re
    from collections import defaultdict

    rows = compile_ti_fixture(endian, tmp_path, exceptions=True)
    symbols = {name: address for name, address, _ in rows}
    local = defaultdict(list)
    for name, address, _ in rows:
        local[name].append(address)
    asm = (tmp_path / "arm_exceptions.asm").read_text()
    wsl = ["wsl", "-d", os.environ["CPP_WSL_DISTRO"], "--exec"]
    dump = run(wsl + ["readelf", "-x", ".c6xabi.exidx", "fixture.out"], tmp_path)
    index_words = {}
    for line in dump.splitlines():
        fields = line.split()
        if not fields or not fields[0].startswith("0x"):
            continue
        words = [
            int.from_bytes(bytes.fromhex(w), endian)
            for w in fields[1:5]
            if re.fullmatch(r"[0-9a-fA-F]{8}", w)
        ]
        for i in range(0, len(words), 2):
            entry = int(fields[0], 16) + 4 * i
            index_words[entry] = (words[i], words[i + 1])
    assert index_words
    expected = {}
    for fn in ("cleanup_case", "catch_case"):
        body = asm.split("__c6xabi_extab$" + fn + ":", 1)[1].split(".symdepend", 1)[0]
        labels = re.findall(r"\$EXTAB_LP\((\$C\$L\d+)\)", body)
        assert len(labels) == (3 if fn == "catch_case" else 1)
        size = next(size for name, _, size in rows if name == fn and size)

        def resolve(label):
            (address,) = {
                ea for ea in local[label] if symbols[fn] <= ea < symbols[fn] + size
            }
            return address

        expected[fn] = [resolve(label) for label in labels]
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))

    def verify(c):
        cursor = ""
        entries = {}
        while True:
            page = c.call(
                "cpp_evidence", scope="unwind", start=cursor, count=12, limit=12
            )
            for record in page["unwind"]:
                ea = int(record["address"], 16)
                assert ea not in entries
                entries[ea] = record
            cursor = page["next_start"]
            if not cursor:
                break
        assert entries.keys() == index_words.keys()
        for ea, (start_word, data) in index_words.items():
            item = entries[ea]
            assert item["range_start"] == hex((ea + 2 * start_word) & 0xFFFFFFFF)
            if data == 1:
                assert item["model"] == "cantunwind"
            elif data >> 31:
                assert item["inline"] and item["personality_index"] == (
                    (data >> 24) & 15
                )
            else:
                assert item["extab"] == hex((ea + 4 + 2 * data) & 0xFFFFFFFF)
        helper = next(
            ea
            for name, ea, _ in rows
            if name.startswith("_Z") and "derived_to_base_conversion_r" in name
        )
        pr4 = c.call("cpp_evidence", addr=hex(helper), scope="unwind")
        assert pr4["inline"] and pr4["personality_index"] == 4
        assert pr4["frame"] == dict(
            restore_sp_from_fp=False,
            stack_increment=40,
            saved_register_mask="0x12ff",
            return_register="B3",
        )
        for fn, pads in expected.items():
            row = c.call("cpp_evidence", addr=hex(symbols[fn] + 2), scope="unwind")
            assert row["recognized"] and row["evidence"] == "ti_c6000_eh", row
            assert row["range_start"] == hex(symbols[fn])
            assert row["extab"] == hex(symbols["__c6xabi_extab$" + fn])
            assert (
                row["personality_index"] == 3
                and row["frame"]["return_register"] == "B3"
            )
            assert [int(s["landing_pad"], 16) for s in row["scopes"]] == pads
            if fn == "cleanup_case":
                assert [s["kind"] for s in row["scopes"]] == ["cleanup"]
                continue
            assert [s["kind"] for s in row["scopes"]] == ["catch", "catch", "catch_all"]
            for scope, name in zip(row["scopes"], ("FirstError", "SecondError")):
                assert scope["type_name"] == name
                assert scope["type_descriptor"] == hex(
                    symbols[f"_ZTI{len(name)}{name}"]
                )
                assert scope["start"] == hex(symbols[fn] + 2)
                assert int(scope["end"], 16) == catch_end
            first = c.call("cpp_evidence", addr=row["address"], limit=1)
            assert first["next_offset"] == 1 and first["scopes"] == row["scopes"][:1]
            last = c.call("cpp_evidence", addr=row["address"], limit=1, offset=2)
            assert last["next_offset"] is None and last["scopes"] == row["scopes"][2:]
            page = c.call("cpp_evidence", scope="unwind", start=row["address"], count=1)
            assert page["unwind"][0]["address"] == row["address"] and page[
                "next_start"
            ].startswith("unwind:")
        assert c.call("cpp_evidence", addr=hex(symbols["raise_case"]), scope="unwind")[
            "inline"
        ]

    catch_asm = asm.split("__c6xabi_extab$catch_case:", 1)[1]
    end_label = re.search(r"\$EXTAB_SCOPE\((\$C\$L\d+)\)", catch_asm).group(1)
    catch_size = next(size for name, _, size in rows if name == "catch_case" and size)
    (end_addr,) = {
        e
        for e in local[end_label]
        if symbols["catch_case"] < e < symbols["catch_case"] + catch_size
    }
    catch_end = end_addr + 2
    saved = tmp_path / "ti-exceptions.i64"
    with live_session(tmp_path / "fixture.out", load_exports=False) as c:
        verify(c)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        verify(c)
        table = symbols["__c6xabi_extab$catch_case"]
        c.python(
            f"import ida_bytes\nida_bytes.put_word({table + 4}, 3)\nida_bytes.put_word({table + 6}, 3)"
        )
        damaged = c.call(
            "cpp_evidence", addr=hex(symbols["catch_case"]), scope="unwind"
        )
        assert "Reserved" in damaged["scope_error"] and "scopes" not in damaged
