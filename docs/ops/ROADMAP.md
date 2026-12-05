# Roadmap

Last updated: 2026-12-05
Status: Active

## Scope Synchronization
This roadmap does not redefine `docs/.ssot/PRD.md` or `docs/.ssot/contracts/*`; it only manages execution priorities.

## Near-term (Now)
1. Close P0/P1 stability issues together with contracts and tests.
2. Regularly review the governance gates (SSOT precedence, consistency, absolute-date, traceability).
3. Automate the doc-code consistency verification routine (pre-release).

## Implemented
- Partial-match candidate review with aligned instruction ranges, cross-build function matching and reviewed transfer of annotations, type definitions, globals and saved local variables were tested against Heroes III builds in IDA Pro 9.2. See [usage and measurements](../tools.md#cross-build-function-transfer).
- Cross-compiler C++ ABI decoding covers method tables (including GCC 2.7 startup descriptors and GNU 2 receiver adjustments), static destructor registrations, AArch32 ELF exception records, Microsoft FuncInfo on x86 PE and FH3/FH4 on x64 PE. Windows x86/x64 regressions check PDB-backed coroutine groups and shared destroy helpers against runtime frame snapshots. Linux x86-64 fixtures built with GCC 15.2, GCC 16.2, Clang 22.1, Clang 23.1 and Intel oneAPI 2026.2.1 verify free and member C++20 coroutines against runtime frame snapshots. Named LLVM-based builds also check cleanup and await-suspend wrapper ownership. Zig 0.17.1 Linux tests verify typed relative virtual calls and coroutine groups linked with static libc++. Member-pointer tests exercise relative user vtables linked with native-width libc++abi tables. In fully stripped Zig executables, tests identify the guard acquire/release pair and primary throw helper and reject damaged diagnostics or exception-class tags. NVIDIA HPC SDK 26.11 host tests verify named and stripped coroutine entries, vtables and member pointers, static destruction and typed throws. Stripped executable and PIE tests cover `-O2`, `-O3` and `-Os`, ordinary callback pairs, corrupted destruction helpers and misdirected completion stores. Android NDK r30 tests cover API 24 on x86, x86-64, ARMv7 Thumb and AArch64. They cross-check stored member pointers, virtual inheritance, named covariant thunks, static lifetime and primary throws, including stripped runtime helpers. TenDRA 4.1.2 i386 tests compare RTTI and member-pointer resolution with an executed virtual diamond and verify the throw descriptor, destructor, catch and cross-cast in the named build. SuperH tests cover the original GCC 2.95.2 frontend and RTTI runtime, with all three vtable layouts in both byte orders. GCC 5.4 and 13.3 tests use little-endian binaries, and GCC 6.4 tests use big-endian binaries with and without symbols. AIX XCOFF32/64 tests verify descriptor-backed methods, multiple inheritance, virtual dispatch and callback recovery on Clang objects. PA-RISC ELF32 tests compare procedure labels, virtual dispatch, RTTI and member pointers against GNU C++ 3.0.4, 3.3.5 and 13.3.0 under QEMU. The Windows IA-64 reader resolves descriptor-backed slots, fixed receiver adjustments and straight-line virtual or callback dispatch on WDK 7.1 and SDK 7.1 builds. Open64 4.2.4 and 5.0 coverage includes x86-64 callbacks that bind the static object inside the exit wrapper. Throw-site decoding covers Microsoft type conversions and Itanium type/destructor arguments. LLVM-MinGW x86/x64 tests compare PE data imports with the import directory and statically linked throw helpers with the original COFF symbols. Itanium member-pointer discovery and value decoding in ELF and x86/x64 PE cover data members, direct methods and virtual slots. Microsoft member-pointer discovery reads PE throw records, method entries, virtual-dispatch slots and data-member offsets. Stored data members can resolve through an object's vbtable. Saved-IDB tests check these results alongside records, unions, bitfields and function-pointer types. See the [compiler test matrix](../compiler-test-matrix.md).
- Selectable machine-trace scanning with end-to-end IDA GUI recovery regressions. See the [tool reference](../tools.md#finding-machine-traces).
- Explicit IDB-scoped Python contexts and canonical served English schemas. See [Tool Contract v1.1](../.ssot/contracts/tool_contract.md#python-execution-contexts); implementation and regression tests are linked there.
- End-to-end request cancellation, including queued stdio requests and IDA native cancellation. See [Routing Contract v2.1](../.ssot/contracts/routing_contract.md#request-cancellation); implementation and regression tests are linked there.
- Issue #24: loaded-input identity verification and removal of path/function-count similarity keys. See [Routing Contract v2](../.ssot/contracts/routing_contract.md#loaded-input-identity); implementation: `src/ida_multi_mcp/router.py`, `src/ida_multi_mcp/identity.py`, and `src/ida_multi_mcp/tools/similarity.py`.

## Mid-term
1. Formalize contract versioning (compatible/incompatible) operational procedures.
2. Split decision records (ADRs) into finer units and strengthen history linkage.
3. Consider turning operational diagnostics (pre/post-install auto-diagnosis) into actual automated scripts.

## N/A
- Runbook: N/A (no on-call/service operation model at this time)
