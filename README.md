This is a fork of [MeroZemory/ida-multi-mcp](https://github.com/MeroZemory/ida-multi-mcp) that fixes bugs in individual MCP tools and in the server that routes requests to IDA.

The fork's recovery tests ran on **IDA Pro 9.2 with Hex-Rays 9.2.0.250908**. The matrix lists the compiler version, target, C++ artifacts and type repairs checked in each build, including which programs ran under emulation and which were checked against linker output. [Compiler test matrix](docs/compiler-test-matrix.md) · [Recovery tests](docs/tools.md#live-recovery-tests)

## MCP command changes since upstream commit `8ff8831`

| Command | What changed |
| --- | --- |
| `cpp_evidence` (new) | Read C++ vtables, RTTI, base displacements and method adjustments across Microsoft, Itanium and legacy ABIs, including Motorola 680x0, MIPS32, PowerPC, TI C6000 ELF in both byte orders, and 16-bit DOS near/far tables and the three x86 vtable encodings tested on EGCS 1.0.3 and 1.1.2, GCC 2.95.2 and its DJGPP DOS port. For MinGW GCC 2.95.3 PE32, read thunk pointers, eight-byte method records and padded 16-byte huge-object records. Recover base types from optimized GNU getters with register arguments or inlined initializers. On Motorola 680x0, read all three vtable encodings emitted by EGCS 1.0.3 and the big-endian base records. Read the startup-initialized class descriptors emitted by GCC 2.7.2.3. Inspect constructors, table stores, indirect calls and static destructor registrations. For Clang relative vtables on x86-64, AArch64 and RISC-V ELF64, resolve 32-bit method offsets, RTTI proxies and virtual-base displacements, including in stripped binaries. On big-endian PowerPC64 ELFv1, resolve function descriptors to code and TOC addresses, and recover receiver and return-pointer adjustments from stripped covariant thunks. Named Itanium thunks expose both adjustments across the tested targets. Read public and private base flags in GCC 3.3 PowerPC RTTI. Discover Itanium pointer-to-member types in ELF, including stripped builds. Decode stored data and method pointers and resolve a virtual method against a supplied object. In Windows PE, discover thrown pointers to methods and fields. Read method entries, receiver adjustments and virtual-call slots. Resolve data-member offsets through an initialized object and its virtual-base table. A known null of the same type can distinguish a first field at offset zero from a null pointer. On RISC-V ELF64, recover the final method and its receiver adjustment from named or stripped GCC and Clang thunks. On Motorola 680x0 ELF, find two-byte-aligned tables and report virtual tail jumps, including the direct target of a guarded call. Recover catch handlers and cleanups from TI C6000 ELF in both byte orders, AArch32 ELF, Windows x86 FuncInfo and Windows x64 FH3/FH4. Trace thrown types and destructors through Microsoft `ThrowInfo` or Itanium `__cxa_throw`, including catchable Microsoft bases and candidate types at merged Itanium throw sites. [Tool arguments and examples](docs/tools.md#c-abi-evidence) |
| `idalib_close` | Close Windows IDA Library workers cleanly so ordinary session closure saves the IDB, including edits made through MCP. The recovery tests can run entirely through headless workers. |
| `decomp_scan` (new) | Find machine traces using the Hex-Rays tree, IDA types, method tables and instructions. Check placeholder names on the selected union member. Find unnamed globals, including unreferenced data objects. Trace PowerPC64 ELFv1 descriptor calls back to callback fields. Report missing function and callback prototypes and conflicting callback declarations at registration or when passing a callback to another function. |
| `declare_type` | Parse declarations through IDAPython. Fix a Windows hang when declaring function-pointer members and return parser errors for individual batch entries. |
| `rename` | Verify local renames in fresh pseudocode and restore local settings if Hex-Rays drops a name. |
| `list_locals` (new), `set_type` | Identify automatic locals by definition and storage and verify a local type change by decompiling again. |
| `analysis_snapshot` (new) | Capture a baseline, report changed sections, and request before/after details for an individual function. |
| `set_type`, `ida://struct/{name}` | Preview and verify individual member type edits, inspect exact bit offsets and widths, and clear the stale IDA function flag when a replacement prototype removes an explicit `__noreturn`. |
| `union_selection` (new) | Inspect overlapping members in pseudocode, select a specific expression, and verify the resulting line. |
| `analyze_batch` | Request a warning-only summary with per-function failures. |
| `decompile` | Read fresh pseudocode after type edits and select a window around a literal match or mapped instruction address. |
| `diff_before_after` | Request a unified diff with configurable context after applying a change. |
| `find_bytes` | Handles IDA 9 search results, hex bytes, wildcards, quoted UTF-8 strings and `L"…"` UTF-16LE strings. Invalid patterns return an error without opening an IDA dialog. |
| `find` | String and immediate searches use IDA’s compiled-pattern API. Invalid immediate values return an explicit error. |
| `insn_query` | Accepts hexadecimal operand filters such as `"0x20"` and applies the requested `offset` and `count` when scanning instructions. |
| `disasm` | Return the declared arguments and return type even when IDA cannot calculate their register or stack locations. Tested on TI C66x in both byte orders. |
| `export_funcs` | With `format="c_header"`, typed functions use IDA’s C declaration printer, which places the function name correctly in the prototype. |
| `get_string` | Reads NUL-terminated data with an explicit encoding and byte limit, including UTF-8, UTF-16LE and Windows-1251. This also works for addresses IDA has not marked as strings. |
| `read_struct` | Decode signed integers, floats and bitfields at their declared widths. Preserve small arrays as byte sequences and distinguish initialized bytes from holes in BSS. |
| `declare_stack` | Accepts the offset reported by `stack_frame` and converts it to the frame-pointer displacement IDA expects. |
| `set_comments`, `declare_stack`, `delete_stack` | Advertise their per-item results in the MCP output schema. |
| `py_context` (new), `py_eval` | Create a context to reuse Python variables, functions and imports within one open IDB. Use `save_as` to keep a result and receive a bounded preview. Omitting `context_id` keeps each call independent. Invalid C declarations passed to `tinfo_t` through `py_eval` return an error without opening a dialog. |
| `get_cached_output` | The first text page of a truncated result and its cached continuation now join into the complete JSON, preserving Unicode and escape sequences. |

## Other MCP changes

- Routed tools advertise their JSON page limit and validate it before running the operation. Instance registration validates port and process ID types before saving them.
- The installer preserves TOML dates and arrays of tables and skips client files with invalid UTF-8. File locks release descriptors on interruption. Headless workers are cleaned up after failed registration, and closing a session respects manager ownership.
- The `ida://types` resource enumerates local types on IDA 9 as well as older SDKs.
- Concurrent jTrans model installations publish a complete model directory atomically.
- Client cancellation reaches the matching IDA operation, including requests queued for execution.
- The router serves the installed schemas for bundled tools even when an older IDA instance connects. List results follow the advertised object wrapper, and arguments that accept either a string or a structured value preserve literal string input.
