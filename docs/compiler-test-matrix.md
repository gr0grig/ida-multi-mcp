# C++ compiler test matrix

Tests ran on December 3, 2026 with IDA Pro 9.2 and Hex-Rays 9.2.0.250908 on Windows. The tests opened disposable databases through the IDA GUI plugin and sent requests through the MCP server to a specific instance. Each synthetic target below includes a saved-IDB check in a fresh IDA process.

The full Windows run passed **658 tests**, including **84 compiler and artifact tests** with their toolchains enabled. Three Unix process-health tests skipped on Windows and passed under WSL. The offline MCP catalogue matched all **67** schemas served by a fresh IDA instance.

## What the tests check

- **Types** means the test uses the compiled program's recorded sizes and relocated addresses to recover a nested record, a two-element array of unions, three adjacent signed/unsigned bitfields, a signed scalar, and a typed callback member. It checks the byte order, padding, field offsets, values, function arguments, return types, the callback's pointer width and the exported C declarations. The test removes two entry prototypes, requires `decomp_scan` to report both, applies verified types through MCP, and repeats the readback after reopening. These are repairs with known fixture declarations. Original member names cannot be recovered from padding or scalar values. [Shared checks](../tests/cpp_recovery_checks.py) · [Layout witness](../tests/fixtures/corpus.h)
- **Scan** means all `decomp_scan` rules run on the repaired reader and callback target, including remnant findings. The test replaces the callback member with an opaque pointer, checks the reported callback problem, restores its function-pointer type and inspects the typed indirect call and local variables. It also checks that the entry and callback findings have cleared. On 16-bit DOS, the entry-prototype check runs without a decompiler.
- **31-rule suite** means dedicated MSVC fixtures positively trigger every advertised rule at the relevant recovery stage. They cover unnamed globals, functions, locals and arguments, decompiler warnings and IDA problems, union selection, function boundaries, callback registration/forwarding and incorrect callback signatures. Cases include MSVC x86 and x64 at `/O1` and `/O2`. An all-rule scan on another compiler does not establish a positive case for every instruction idiom. [Recovery suite](../tests/test_decomp_scan_gui.py)
- **Runtime** means the fixture ran on Windows, Linux under WSL, DOSBox or QEMU as indicated. Modern RTTI fixtures report physical table addresses, first targets and subobject offsets. An independent symbol table or linker map supplies expected addresses on the static-only targets. For Mach-O the deployment targets identify the format and ABI of the generated file.

## Synthetic targets

| Compiler | Target and independent check | C++ evidence checked | Recovery through MCP |
| --- | --- | --- | --- |
| Borland Turbo C++ 1.01 | 16-bit DOS MZ, small, medium, compact and large models. DOSBox 0.74-3 plus linker map. | Near vfptr stores in all four models, near method pointers in small/compact and relocated segment:offset pairs in medium/large. Method addresses match execution and the map. A plain function array and a far table missing a relocation are rejected. | Types and entry-prototype scan in all four models. Data/code pointer widths are 2/2, 2/4, 4/2 and 4/4 bytes respectively. No 16-bit Hex-Rays pseudocode. |
| AT&T Cfront 3.0.3, rehosted translator | Linux ELF i386 with a 32-bit target size table (musl C backend, QEMU), and ELF x86-64 (host C backend, WSL) | Named primary and secondary `__vtbl__` groups, null header and terminator, 8-byte and 16-byte `__mptr` records respectively, negative per-slot `this` adjustment, exact method target and damaged-slot rejection. | Types + scan. The translated C uses an `int` storage unit for the bitfields. |
| Microsoft Visual C++ 6.0, CL 12.00.8168 | Windows PE32 x86, runtime | Microsoft locator, class names, primary/secondary tables, virtual diamond, template, exact targets, concrete base displacements, damaged metadata | Types + scan |
| Microsoft Visual C++ .NET 2003, CL 13.10.3077 | Windows PE32 x86, runtime | Same classic Microsoft fixture and displacement checks as VC6 | Types + scan |
| Microsoft Visual C++ 2005 RTM, CL 14.00.50727.42 | Windows PE32 x86 and PE32+ x64, runtime | Absolute and image-relative RTTI, multiple/virtual inheritance, abstract and template classes, concrete object offsets and indirect calls | Types + scan on both architectures |
| Microsoft MSVC 14.50, CL 19.50.35722 | Windows PE32 x86 and PE32+ x64, runtime | Primary/secondary and abstract tables, hierarchy and virtual-base offsets. Additional x64 cases disable RTTI, inspect named locator components and damage the locator. | Types + scan, plus the 31-rule suite |
| Watcom C++ 11.0c | Win32 PE (Windows), DOS/4GW LE (DOSBox), OS/2 LX (WLINK map) | Runtime RTTI adjustment records, base list, secondary vfptr, virtual inheritance, template and damaged-prefix rejection. Runtime object offsets on Win32 and DOS. | Types + scan on all three formats |
| Open Watcom C++ 1.9 | Win32 PE, DOS/4GW LE, OS/2 LX. Same execution and map checks as 11.0c. | Same three-format RTTI checks. An additional Win32 build checks the RTTI-disabled path. | Types + scan on all three RTTI-enabled builds |
| Open Watcom C++ 2.0 beta, 2026-11-27 build | Win32 PE, DOS/4GW LE, OS/2 LX. Same execution and map checks as 11.0c. | Same three-format RTTI checks, using this compiler and its runtime | Types + scan on all three formats |
| Borland C++ 5.5.1, classic | Windows PE32 x86, runtime | Borland type descriptors, secondary group, regular and virtual base lists, concrete object offsets, templates and corrupt-link rejection | Types + scan |
| Embarcadero C++ 7.30, C++Builder 10.2.3 `bcc32c` (LLVM 3.3.1) | Windows PE32 x86, runtime | Itanium-style RTTI with Borland-encoded names, table discovery in the code segment, qualified names, multiple/virtual inheritance and template tables | Types + scan |
| Digital Mars C++ 8.57 | Windows PE32 x86, runtime | Packed RTTI base entries, shared class descriptor across secondary tables, virtual diamond, concrete-object identification of the vfptr | Types + scan |
| GNU C++ 2.95.2, Debian 20000220 | Linux ELF i386, original C++ frontend and runtime under QEMU | Pre-Itanium thunk tables, type getters and storage, base flags, secondary header, concrete virtual-base pointer and first method after the two-word header | Types + scan |
| GNU C++ 4.8.1 | Linux ELF x86-64, runtime | Itanium RTTI, abstract and secondary tables, virtual diamond, template, slot target and indirect call | Types + scan |
| GNU C++ 9.5.0 | Linux ELF x86-64, runtime | Same Itanium fixture | Types + scan |
| GNU C++ 11.2.1, musl | Linux ELF i386, static, QEMU | Same Itanium fixture with 32-bit pointers | Types + scan |
| GNU C++ 12.4.0, MIPS cross compilers | Linux MIPS32 O32 ELF, big- and little-endian, QEMU | Itanium primary, secondary, abstract and template tables, signed virtual-base displacements and concrete offsets in a diamond. Named and stripped builds for each byte order. | Types + scan on all four builds |
| GNU C++ 13.3.0 | Linux ELF x86-64 under WSL, runtime | Itanium fixture, PIE, stripped build, RTTI disabled, invalid base cycle, `operator new` followed by a constructor | Types + scan |
| GNU C++ 13.3.0, ARM hard-float cross compiler | Linux ELF Armv7-A, ARM and Thumb code, QEMU user mode | Primary/secondary and abstract tables, virtual diamond, stored mode bit and canonical method addresses. Thumb exception tests compare named and stripped ELF against the runtime and `readelf --unwind`. | Types + scan in ARM and Thumb builds |
| GNU C++ 13.3.0, PowerPC cross compiler | Linux ELF32 PowerPC, big-endian, QEMU | Itanium class descriptors and both branches of a virtual diamond, actual method addresses and indirect calls before and after stripping. | Types + scan in both binaries |
| GNU C++ 14.2.0 | Linux ELF x86-64, runtime | Same Itanium fixture | Types + scan |
| MinGW-w64 GCC 16.1.0, MSYS2 UCRT64 | Windows PE32+ x64, runtime | Itanium RTTI inside PE, secondary/virtual bases, abstract and template classes, dispatch | Types + scan |
| LLVM Clang 18.1.3 | Linux ELF x86-64 under WSL and ELF AArch64 under QEMU | Itanium RTTI and dispatch on both ISAs. A stripped x86-64 PIE also checks relocated pointers. | Types + scan on both architectures |
| LLVM Clang 18.1.3, ARM hard-float target | Linux ELF Armv7-A, ARM and Thumb code, QEMU user mode | Same object layout, dispatch and mode-bit checks as GNU Armv7-A. Named and stripped Thumb exception fixtures check typed handlers and cleanups. | Types + scan in ARM and Thumb builds |
| Arm Toolchain for Embedded 22.1.0 | Bare-metal Armv6-M ELF, Thumb on a Cortex-M0, QEMU micro:bit with semihosting | Object layout, dispatch, tagged method pointers and the picolibc exception index with its alignment padding. Named ELF checks GNU C++ action chains. Stripped ELF checks the generic personality address and range. | Types + scan on Cortex-M0 |
| LLVM Clang 18.1.3, MIPS and PowerPC cross targets | Linux ELF MIPS32 O32 in both byte orders and big-endian PowerPC32, QEMU | Itanium hierarchy, secondary and virtual bases, dispatch targets and abstract tables on all three targets. | Types + scan |
| Open64 Compiler Suite 5.0 (2011) | ELF x86-64 under WSL and static i386 under QEMU | Itanium RTTI, virtual diamond, base offsets, abstract and template tables, indirect dispatch and saved-IDB readback. Open64 compiled the objects. The x86-64 build links with system G++ and the i386 build with the musl GNU runtime. | Types + scan on both architectures |
| LLVM Clang 22.1.8, `clang-cl` | Windows PE32+ x64, runtime | Microsoft RTTI and virtual bases emitted by Clang | Types + scan |
| LLVM Clang 22.1.8, Darwin target | Mach-O x86-64 (macOS 10.15) and arm64 (macOS 11), static | Linked dylib, `llvm-nm` symbol addresses and IDA relocations, primary slot, type descriptor, two base offsets, and VTT entries | Types + scan on both targets. No execution on macOS. |
| Zig 0.15.2, `zig c++` | Windows PE32+ x64, Microsoft ABI, runtime | Microsoft RTTI, slot targets and virtual inheritance emitted by the bundled frontend | Types + scan |
| Intel C++ Compiler Classic 2021.10.0 | Linux ELF x86-64, runtime | Itanium RTTI, primary/secondary tables, template, virtual diamond and dispatch. The fixture links the Intel support archive. | Types + scan |
| Intel oneAPI DPC++/C++ Compiler 2023.2.0 | Linux ELF x86-64, runtime | Same fixture generated with `icpx` | Types + scan |
| IBM XL C/C++ Community Edition 16.1.1.3 | Linux ELF PowerPC64LE ELFv2, compiler and fixture under QEMU | IBM multiple-inheritance flag, base offsets, table address points, callable targets and virtual dispatch through the ELFv2 entry thunk | Types + scan |
| Freescale CodeWarrior for MPC55xx/MPC56xx 2.10, Embedded PowerPC C/C++ 4.3 build 224 | Big-endian ELF32, PowerPC EABI. QEMU executes the generated C++ and a Linux syscall entry harness writes the results. | Metrowerks RTTI header, flat public base list, secondary vfptr, virtual diamond, repeated nonvirtual base, template, exact targets and corrupt header. Runs with and without symbols. | Types + scan in both binaries, including big-endian bitfield and union values |

Cfront runs used a Linux port of the historical translator and modern C backends. Watcom 11.0c's public package omits third-party OS import libraries, so the Win32 and OS/2 links use the corresponding Open Watcom 1.9 import libraries. The IBM fixture links the XL runtime archive. The CodeWarrior test uses its own compiled C++ object and a freestanding harness linked by LLD. [Cfront port](https://github.com/descent/cfront-3/tree/can_build_in_linux) · [Open Watcom archive](https://openwatcom.org/ftp/archive/11.0c/)

## AArch32 exception checks

GCC, Clang and Arm Toolchain for Embedded each built the same C++ source. All three programs ran two typed catches, a catch-all and four destructor cleanups. The IDA test compares protected ranges, external table addresses, personalities and unwind bytes with GNU `readelf --unwind`. It checks caught types against linker symbols recorded before stripping. The Linux builds retain an identifiable dynamic C++ personality after stripping. The stripped bare-metal build retains its address. Each test reopens the IDB and repeats the checks. [C++ fixture](../tests/fixtures/arm_exceptions.cpp) · [Test assertions](../tests/test_arm_unwind_gui.py) · [Arm toolchain release](https://github.com/arm/arm-toolchain/releases/tag/release-22.1.0-ATfE)

Three additional fixtures use hand-written compact exception records for personalities PR0, PR1 and PR2. The GNU ARM unwinder executes the typed reference catch, catch-all, cleanup and exception-specification paths under QEMU. The propagation barrier is inspected in IDA and exercised on its normal-return path. The tests also check scope pagination and rejection of a reserved descriptor kind. These fixtures establish coverage of the documented encoding independently of a compiler's decision to emit it. [Assembly records](../tests/fixtures/arm_compact.S) · [Runtime witness](../tests/fixtures/arm_compact_witness.cpp) · [Arm EHABI specification](https://github.com/ARM-software/abi-aa/blob/main/ehabi32/ehabi32.rst)

## Static destructor registration

GNU C++ 13.3 on x86-64 and Armv7-A Thumb, and Clang 18.1.3 on Armv7-A Thumb, each built two function-local static objects with a shared destructor. The programs ran a separate exit callback and then destroyed the two objects in reverse construction order. Six IDA runs checked named and stripped ELF files, including a fresh IDB reopen. Each registration had to match the callback, object and DSO handle from the original link. GCC on ARM used `__aeabi_atexit` with the object first. The other two builds used `__cxa_atexit` with the callback first. The tests also checked both guard calls, pagination through callers and a callback loaded from a mutable variable. [C++ fixture](../tests/fixtures/cpp_static_lifetime.cpp) · [Test assertions](../tests/test_cpp_lifetime_gui.py)

## Original vendor binaries

| Original file | Checked using the shipped bytes | Coverage |
| --- | --- | --- |
| Visual C++ 2005 RTM `msvcr80.dll` 8.00.50727.42, x86 and x64 | PE export address, `std::bad_cast` vftable, first function entry and `std::exception` parent | Read-only ABI regression |
| Ubuntu `libstdc++.so.6.0.18`, x86-64 | ELF dynamic symbols, `std::bad_cast` primary table and parent, fundamental `int` descriptor and `const int *` qualifier and pointee | Read-only ABI regression |

## Reproducing the checks

Set `IDA_GUI` to the IDA executable with this plugin installed. Set `MSVC_X86_BIN` for the MSVC recovery suite and `CPP_WSL_DISTRO` for Linux targets. Each compiler-specific test names the remaining required variables in its skip message. They point to existing compiler roots, drivers, emulators or sysroots. `CPP_LLVM_BIN` supplies the Windows LLVM tools. Use `LM_LICENSE_FILE` for an installed CodeWarrior license where required. The Cfront i386 translator must use an i386 target size/alignment table. LLVM, IBM and other cross drivers must compile **and** link for the selected target.

| Build environment | Extra test settings |
| --- | --- |
| Microsoft ABI | `MSVC_X86_BIN`, optional `MSVC_X64_BIN`, `CPP_VC6`, `CPP_VC2003`, `CPP_VC2005`, `CPP_CLANG_CL`, `CPP_ZIG`. The latter two compile an object for the MSVC linker. |
| Other Windows and DOS | `CPP_MINGW_CXX`, `CPP_BCC55`, `CPP_BCC102`, `CPP_DMC`, `CPP_TURBO101`, `CPP_DOSBOX`, `CPP_WATCOM_11`, `CPP_WATCOM_19`, `CPP_WATCOM_2`. |
| Linux x86 and GNU 2 | WSL `g++`, `clang++`, `cpp`, `as` and `ld`. Extra compiler paths use `CPP_WSL_GCC48`, `CPP_WSL_LEGACY_CXX`, `CPP_WSL_EXTRA_CXX`, `CPP_WSL_MUSL32_CXX` and `CPP_GNU295_ROOT`. Set `CPP_WSL_QEMU_I386` for i386 emulation and `CPP_WSL_HISTORIC_LIB` for the vendor runtime test. |
| Cfront | `CPP_WSL_CFRONT` for the x86-64 translator, `CPP_WSL_CFRONT32` for its i386 profile, and `CPP_WSL_CFRONT32_CC` for the target C backend. Each receives C++ preprocessor output and emits C with `+a1`. |
| Intel | `CPP_WSL_ICPC`, `CPP_WSL_INTEL_LIBIRC`, `CPP_WSL_ICPX`. |
| Linux AArch64 and IBM PowerPC64LE | `CPP_WSL_ARM64_CXX`, `CPP_WSL_QEMU_ARM64`, `CPP_WSL_ARM64_SYSROOT`, `CPP_WSL_XLC`, `CPP_WSL_QEMU_PPC64`, `CPP_WSL_PPC64_SYSROOT`. For XL, the compiler driver uses the native XL frontend, `-qrtti`, `-qnoinline` and the target XL runtime. |
| Linux AArch32 | `CPP_WSL_ARM32_GXX`, `CPP_WSL_ARM32_CLANG`, `CPP_WSL_ARM32_SYSROOT`, `CPP_WSL_QEMU_ARM32`. The GCC driver also builds the compact assembly fixtures. |
| Bare-metal Armv6-M | `CPP_WSL_ATFE` points to the Arm toolchain root with its bundled linker scripts. `CPP_WSL_QEMU_SYSTEM_ARM` selects a full-system emulator with the micro:bit machine. |
| Linux MIPS32 and big-endian PowerPC32 | For each of `MIPS`, `MIPSEL` and `PPC32`, set `CPP_WSL_<arch>_GXX`, `CPP_WSL_<arch>_CLANG`, `CPP_WSL_<arch>_SYSROOT` and `CPP_WSL_QEMU_<arch>`. GNU drivers produce the stripped variants. |
| Open64 5.0 | `CPP_WSL_OPEN64` points to the 2011 `openCC` driver. The i386 test also uses `CPP_WSL_MUSL32_CXX` and `CPP_WSL_QEMU_I386`. The tests stage source on the WSL native filesystem for the historical frontend. [Official Open64 binary](https://sourceforge.net/projects/open64/files/open64/Open64-5.0/open64-5.0-0.x86_64.tar.bz2/download) |
| Embedded PowerPC | `CPP_MWCCEPPC`, `CPP_WSL_QEMU_PPC`, WSL Clang for the assembly harness, and `CPP_LLVM_BIN` for LLD and the symbol tools. |

```sh
python -m pytest -q -rs
python -m pytest -q -rs tests/test_cpp_artifacts_gui.py tests/test_legacy_cpp_gui.py tests/test_metrowerks_gui.py tests/test_arm_unwind_gui.py tests/test_cpp_lifetime_gui.py
python -m pytest -q -rs tests/test_decomp_scan_gui.py
```

Compiler-independent server, cancellation, Unicode, schema, pagination and resource tests run once per full suite. The three Unix process-health tests skipped on Windows also run in WSL using `python3 -m pytest -q tests/test_health.py -k unix`. The test source records the build flags, fixture, execution method and individual assertions. [Windows, ELF and Mach-O](../tests/test_cpp_artifacts_gui.py) · [DOS, OS/2, classic Win32, GNU 2 and Cfront](../tests/test_legacy_cpp_gui.py) · [Metrowerks PowerPC](../tests/test_metrowerks_gui.py)

## Coverage limits

Oracle Developer Studio 12.6 required an authenticated download and no local distribution was available. Sun/Oracle Studio, Metrowerks for vintage Mac and consoles, IBM VisualAge for OS/2, IBM XL for AIX, HP aCC, SGI MIPSpro and proprietary Arm Compiler 5/6 have no verified row here. The Turbo C++ 1.01 distribution used here lacks `C0H.OBJ` for the huge-model link. OS/2 and Mach-O results are static. A tested compiler family, ABI or processor does not independently verify another product, optimization setting, platform, or stripped variant.
