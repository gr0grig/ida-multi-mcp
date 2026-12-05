# Product Requirements Document (PRD)

Last updated: 2026-12-05
Status: Active
Change class: B (scope/architecture)

## 1. Product Goal
`ida-multi-mcp` provides an analysis environment that safely routes to multiple IDA instances through a single MCP endpoint.

## 2. Core Requirements
- Explicit per-instance routing: every IDA tool call requires `instance_id`.
- Reviewed annotation transfer matches functions across related same-architecture builds and supports manual inspection of matching fragments before editing. It can transfer prototypes, named type definitions and bound global or local metadata. See [usage and validation](../tools.md#cross-build-function-transfer) and [implementation](../../src/ida_multi_mcp/tools/build_match.py).
- Multi-instance operation: supports concurrent analysis of multiple binaries.
- Selected workers expose database display settings and session-scoped decompiler limits through [ida_settings](../tools.md#instance-settings).
- Loaded-input identity verification follows [Routing Contract v2.1](contracts/routing_contract.md#loaded-input-identity), implemented by `src/ida_multi_mcp/router.py` and `src/ida_multi_mcp/identity.py`.
- End-to-end cooperative request cancellation follows [Routing Contract v2.1](contracts/routing_contract.md#request-cancellation), implemented by `src/ida_multi_mcp/server.py`, `src/ida_multi_mcp/router.py`, and `src/ida_multi_mcp/ida_mcp/sync.py`.
- Tool surface stability: maintains tool visibility via static + dynamic schema federation.
- C++ evidence queries expose compiler metadata, the provenance of each finding, and paged function observations. On Windows PE x86/x64, [coroutine queries](../../src/ida_multi_mcp/ida_mcp/cpp_coroutine_pe.py) reconcile PDB types with native header stores and report possible owners of a folded helper. On x86-64 ELF, coroutine queries link the named factory, resume and destroy functions and compare those entries with a mapped frame header. Owner references identify named LLVM cleanup and await-suspend helpers. For static libc++ builds, [allocator evidence](../../src/ida_multi_mcp/ida_mcp/cpp_libcpp_new.py) links a bounded retry loop and its failure type to the factory. For stripped x86-64 ELF, recorded guard-byte accesses, pthread calls and diagnostics identify local-static guards. Exception header fields and the unwind handoff identify primary throws in the tested static libc++abi ELF and LLVM-MinGW PE builds. PE callers can also load an external type descriptor through an import slot. Such events expose the slot address and its source module. Android NDK r30 static library fingerprints identify local-static guard operations, destructor registration and primary throws. A bounded Thumb call-site reader handles referenced code without an IDA function entry. In stripped NVIDIA ELF files the [instruction reader](../../src/ida_multi_mcp/ida_mcp/cpp_coroutine_spill.py) checks the saved allocation, factory returns and frame fields used by both helpers. Exact queries with `include_candidates` also report groups in stripped binaries when frame allocation, completion and destruction agree. On TenDRA i386 ELF, validated RTTI supplies base access, method adjustments and member-pointer encodings. Named runtime calls can also expose a throw, catch or cast type. On little- and big-endian SuperH, the reader follows GNU 2 RTTI initializers and traces register-indirect method calls, callback fields and receiver thunks in GNU Itanium ABI binaries. AIX XCOFF32/64 method slots expose the relocated entry and TOC anchor. On PA-RISC ELF32, evidence connects a tagged procedure label to its code entry and global pointer, including through an IPLT relocation. On Windows IA-64, method slots expose the descriptor, executable entry and module global pointer. Instruction evidence identifies receiver adjustments and indirect descriptor calls. On x86-64 ELF, a fixed exit callback may expose the inner call and the object's address separately from the registration arguments. In mixed x86-64 ELF builds, a pointer-width libc++abi implementation table and its metaclass can identify the type of a relative-vtable descriptor. ELF and MinGW PE member-pointer queries discover Itanium type descriptors and decode a supplied value against its owner and pointee. On x86/x64 PE, member-pointer queries discover Microsoft ThrowInfo records for methods and data members and interpret stored values using the declared representation size. Data-member queries can use an initialized object and a same-type null value. See the [tool reference](../tools.md#c-abi-evidence) and [tested compilers](../compiler-test-matrix.md).
- Decompilation review exposes paged, evidence-based machine traces and supports rescanning after IDB edits. See the [tool reference](../tools.md#finding-machine-traces).
- Explicit in-memory Python contexts preserve work between MCP calls while retaining stateless execution by default; see [Tool Contract v1.1](contracts/tool_contract.md#python-execution-contexts).
- Install/operational practicality: supports cross-platform plugin installation and MCP client configuration automation.

## 3. In Scope
- Registry-based instance lifecycle management
- Router-based `instance_id` enforced dispatch
- Cache/paged retrieval of large responses
- IDA plugin auto-load/auto-register

## 4. Out of Scope
- External public HTTP API platform
- DB-backed persistent storage
- On-call operational services (services requiring a runbook)

## 5. Project Profile
```yaml
project_profile:
  interfaces:
    http_api: false
    external_api: false
    cli: true
  persistence:
    has_db_or_persistent_store: false
  ai_tooling:
    uses_ai_agents: true
    uses_rag_kb: false
```

## 6. N/A Document Types
- API Spec: `N/A`
- Data Model/Schema (DB): `N/A`
- Runbook: `N/A`
- KB Config: `N/A`

## 7. Authority Links
- Contracts (SSOT): `docs/.ssot/contracts/INDEX.md`
- Decisions: `docs/.ssot/decisions/INDEX.md`
- Architecture: `docs/.ssot/architectures/00_INDEX.md`
- Roadmap: `docs/ops/ROADMAP.md`
