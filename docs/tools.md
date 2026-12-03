# Tool Reference

Last updated: 2026-12-03

[Documentation index](README.md)

## Management Tools

The server provides built-in management tools:

### list_instances()
Lists all registered instances with metadata (binary name, path, architecture, port, **type**: `gui` or `idalib`).

### refresh_tools()
Re-discovers extension tools from IDA instances. Bundled descriptions and schemas come from the installed catalogue, so an older peer cannot remove current parameters. Reconnect the MCP client after updating the central package to reload its advertised catalogue.

### get_cached_output(cache_id, offset, size)
For a routed IDA call, set `max_output_chars` to a nonnegative integer to size its first JSON page (default 10,000 characters, zero for the full result). Use the cache ID and offset from the truncation notice. Append each returned chunk to the text preceding the notice, then parse the completed JSON. To fetch the whole result in one call, use `offset=0, size=0`. [Tool Federation Contract v1.1](.ssot/contracts/tool_contract.md#output-rules)

### decompile_to_file(...)
Decompile functions and save results directly to files on disk. Requires `instance_id`.

### idalib_open(input_path, timeout, unsafe) *(IDA Pro only)*
Open a binary in a new headless idalib session. Spawns a subprocess, waits for auto-analysis, registers in the shared registry.

### idalib_close(instance_id) *(IDA Pro only)*
Close a headless session owned by this manager. On Windows the manager signals the worker through a local event. The worker finishes the active request and saves its IDB on ordinary closure. The manager can terminate an unresponsive worker after a timeout and removes the registry entry once it confirms exit. A different manager returns an ownership error.

### idalib_list() *(IDA Pro only)*
List all managed headless idalib sessions.

### idalib_status(instance_id) *(IDA Pro only)*
Health/readiness check for a specific idalib session.

### Function Similarity (BCSD)
Local, cross-instance binary code similarity — no cloud, no external service. Signals are name-independent (survive stripping): instruction-shingle MinHash, IDF-weighted imported-API / string / constant anchors, and CFG structure/shape, plus symbol-gated pseudocode tokens. An optional `[neural]` extra adds on-demand jTrans embeddings for anchor-less cross-compiler matches.

- **`index_functions(instance_id, rebuild=False)`** — build/refresh the searchable index for a binary (content-hash keyed, persisted under `~/.ida-mcp/index/`, incremental, backgroundable).
- **`index_status(instance_id)`** — index readiness, function count, staleness, and background progress.
- **`similar_functions(instance_id, func, top_k=20, scope="binary"|"instances"|"all")`** — rank the most similar functions within the binary or across instances; returns a per-signal breakdown and confidence label.
- **`compare_functions(a, b)`** — direct pairwise similarity between two functions (optionally across instances).

## Reading strings by address

Use `get_string` with an address from the disassembly or decompiler. For example, `get_string(instance_id="…", addrs="0x401000", encoding="utf-8", max_length=256)` reads up to 256 bytes looking for the terminator. Omit `encoding` to use IDA’s string information. With an explicit encoding, inspect the per-address error if decoding fails or the terminator falls outside the byte limit. See [the implementation](../src/ida_multi_mcp/ida_mcp/api_memory.py).

## Python Execution

### py_eval(instance_id, code, context_id="", save_as="")

Runs code on the selected IDA instance's main thread and returns `result`, `stdout`, and `stderr`. Omit `context_id` for a fresh namespace. Supply a context ID to retain user variables, function globals, mutable objects, and IDA imports. A final expression produces the result. Both modes use the same restricted builtins and IDA import policy.

Invalid C declarations passed to `ida_typeinf.tinfo_t` during `py_eval` return a Python error in `stderr` without opening a dialog.

### py_context(instance_id, action, context_id="", name="")

`create` returns a new opaque ID, optionally labelled with `name`. `list` returns metadata; `inspect` returns variable names and types without calling their representations. `reset` clears one namespace and its counters; `delete` releases it. The ID is required for inspect/reset/delete. Up to 32 contexts may exist per open database.

Contexts survive MCP client reconnects while their IDA process and database remain open. They are cleared on database close/switch or process exit and are never serialized to disk. Errors and cancellation can leave partial bindings and database mutations; use reset explicitly if needed. The authoritative lifecycle is [Tool Federation Contract v1.1](.ssot/contracts/tool_contract.md#python-execution-contexts).

Implementation: `src/ida_multi_mcp/ida_mcp/api_python.py`; tests: `tests/test_python_contexts.py` and `tests/test_py_eval_semantics.py`. English tool descriptions are also served through MCP `tools/list` from `src/ida_multi_mcp/ida_tool_schemas.json`.

## Cancellation

Send the standard `notifications/cancelled` notification with the original client's `requestId`. The central server maps it to the exact downstream request and returns JSON-RPC `-32800`. Cancellation is cooperative and does not undo completed changes. Queued requests cancelled before execution do not start an IDA operation. See [Routing Contract v2.1](.ssot/contracts/routing_contract.md#request-cancellation), `src/ida_multi_mcp/router.py`, and `tests/test_routed_cancellation.py`.


## Compact results

- `disasm(addr, max_instructions=1)` returns a one-instruction preview with `asm.arguments` and `asm.return_type` when IDA has a function declaration. These fields are available on TI C6000 even when IDA cannot assign argument locations.

- `decompile(addr, match="Value_Let", occurrence=2, context_lines=3)` returns a window around the second matching line. Alternatively, pass `at_ea` for an exact instruction address with a mapped Hex-Rays tree item. `matching_lines` counts distinct lines. An unavailable occurrence returns empty code. Line numbers start at one.
- `diff_before_after(..., format="unified", context_lines=2)` returns a unified diff after the requested action. An unchanged listing returns `changes_detected: false`. The default `full` format returns both listings.
- `py_eval(..., context_id=ctx, save_as="rows")` stores the native Python result and returns a bounded `summary`. For built-in lists, tuples and dictionaries the preview contains up to three items (keys for dictionaries). Nested containers are represented by type. Read a subset later with `py_eval(code="rows[:5]", context_id=ctx)`. Printed output is still returned separately.
- Text results preserve Unicode directly. Cache offsets count characters in the serialized JSON.

Pass the target `instance_id` with each call. Implementation and schemas are in [the IDA tools](../src/ida_multi_mcp/ida_mcp/) and [the bundled catalogue](../src/ida_multi_mcp/ida_tool_schemas.json).

## Finding machine traces

`decomp_scan` reads the current IDB and decompiles each selected function afresh. Call `analysis_wait` first on a newly opened binary. For example, to inspect layout and calling conventions in two functions, send these arguments to `decomp_scan`.

```json
{"instance_id":"<id>","addrs":["0x401000","0x401120"],"kinds":["layout","prototypes"],"limit":20}
```

Each finding has a rule ID, the function entry, the evidence address, an explanation and a status. A `defect` records a concrete failure, generated name or demonstrated ABI inconsistency. A `review` records observable evidence that requires judgment, such as three fixed offsets from the same untyped base. A `remnant` records a recognizable code-generation idiom. The default `kinds="all"` returns defects and review candidates. Pass `include_remnants=true` to see all three classes. Requesting an exact rule ID, `width` or `remnants` also shows the corresponding remnants.

| Group | Rule IDs | Evidence |
| --- | --- | --- |
| `names` | `function_name`, `argument_name`, `local_name`, `global_name` | Generated function and callee names, numbered handlers, unnamed arguments, locals and referenced global objects |
| `globals` | `global_name` | Standalone IDB scan of defined objects in data and BSS segments, including objects without references |
| `layout` | `raw_fields`, `pointer_stride`, `field_type`, `type_conflict`, `object_type`, `table_element` | Byte offsets and access widths grouped by object, scalar address arithmetic with variable indices, placeholder members, casts between records, method-table stores and indexed loads wider than the declared element |
| `data` | `global_name`, `absolute_memory`, `untyped_constant` | Referenced data symbols, raw addresses and unnamed discriminants in switch tables, comparisons and lowered subtraction chains |
| `prototypes` | `function_prototype`, `callback_prototype`, `return_cast`, `argument_type`, `call_signature`, `register_argument`, `return_width` | Caller/callee type evidence, Hex-Rays diagnostics and ABI checks. On x86-32 the scanner also checks stack cleanup at RET, incoming registers overwritten before use, and partial EAX definitions in straight-line leaf returns |
| `virtual_calls` | `method_table`, `virtual_slot` | Function pointers stored as a table at object offset zero and indirect calls through the receiver's table |
| `width` | `partial_value`, `bit_coercion`, `packed_bits` | Partial-register helpers, pair/coercion helpers and masked bit assembly |
| `control_flow` | `jumpout`, `noreturn`, `ida_problem`, `decompile_failed`, `warning` | Escaping control flow, x86-32 RET in a function marked noreturn, IDA Problems within function chunks, native failure reasons and other Hex-Rays warnings |
| `uninitialized` | `uninitialized_local` | Undefined-variable warnings or a register local read without a visible definition |
| `remnants` | `inline_assembly`, `partial_value`, `bit_coercion`, `packed_bits` | Assembly blocks and width-related code-generation idioms |

`type_conflict` flags a direct pointer cast between sibling records even when they share a base. It follows typedefs and accepts casts between a record and its base or embedded record at offset zero. For multiple inheritance, inspect the pointer adjustment to a secondary base. `field_type` reports the declaring record of a placeholder reached through nested arrays.

On MSVC x64, a virtual method call and an ordinary callback with no arguments can compile to identical instructions. If Hex-Rays recovers no receiver argument, `virtual_slot` has insufficient evidence to distinguish them. Recover the receiver and table types from other uses, then verify the call with `decompile`.

### Function and callback prototypes

Use `kinds="function_prototype"` to find function entries without an applied signature. This selector reads IDA's type information directly and works even when Hex-Rays cannot decompile the function. IDA marks user and type-library declarations as definitive. An automatically inferred prototype can appear in pseudocode while the entry still produces a `review` finding.

Use `kinds="callback_prototype"` to inspect indirect calls, callback assignments, function-pointer casts and arguments passed to callback parameters. The `subject` identifies the argument, local, global, record field, indexed slot or function return that needs attention. When two applied declarations are available, the scanner can report an incompatible registration or forwarded argument. A call through an untyped pointer alone may leave the calling convention, argument count or result width ambiguous.

For example, if the result names `field Hooks.run` and the callback implementation has a verified signature, declare the matching function-pointer typedef and use `set_type` with `kind="field"` to apply it to the field. For a local callback, select its `local_id` with `list_locals`. For a callback parameter or return, update the function signature. Rescan the caller and the implementation, then inspect the call in fresh pseudocode. On x64, Hex-Rays may retain a separate operand type at an indirect call. When the ABI is known, the callback fixture demonstrates applying the verified signature to that call operand via `py_eval`.

### Live recovery tests

The live recovery suite was tested on **IDA Pro 9.2** on Windows. It exercises every rule advertised in the `decomp_scan` schema. The tests reopen saved IDBs in a new IDA process and check the recovered types or pseudocode alongside the scan results. The code-generation cases also verify that expected `remnant` findings remain visible when requested.

Run `python -m pytest tests/test_decomp_scan_gui.py -k callback_prototypes` for the [callback fixture](../tests/fixtures/decomp_callbacks.c). Its native self-check exercises both callback implementations. The IDA tests cover MSVC x86 and x64 at `/O1` and `/O2`, including a callback stored in an array, a callback returned from a factory, registration without a call, and forwarding a callback to a typed parameter. At both registration and forwarding sites, they inject a wrong argument count and return width on both architectures and a wrong calling convention on x86. After repair, they read the saved calling convention, argument types and return width directly from IDA and check the indirect calls in pseudocode.

The [C++ fixture](../tests/fixtures/decomp_inheritance.cpp) exercises both x86 and x64 with MSVC `/O1` and `/O2`. Run `python -m pytest tests/test_decomp_scan_gui.py -k inheritance` with the GUI test environment described below to repeat the scan, type repairs and saved-IDB checks.

Run `-k packed_records` for the [packed-record fixture](../tests/fixtures/decomp_packed_bits.cpp). It checks a 15-byte packet, an array of nested unions, and adjacent signed and unsigned bitfields before and after reopening the IDB. Hex-Rays can render a bitfield read as shifts and a mask. `field_type` recognizes a contiguous low mask with an optional logical right shift, a sign-extending shift pair, and a masked XOR assignment when the affected range exactly matches a placeholder bitfield of the pointed-to record. A partial overlap alone is insufficient evidence.

Run the same command with `-k advanced_cpp` for the [advanced C++ fixture](../tests/fixtures/decomp_advanced_cpp.cpp). Each build executes a native self-check before IDA opens the DLL. The GUI checks virtual-base displacement on both paths of a diamond, the strides of two template instantiations, an adjusted member-function pointer, union choices and destructor effects on normal returns. For a virtual base, the recovered pseudocode can retain a load through the displacement table. The original C++ class declaration and template spelling require source-level evidence.

Omit `addrs` to page through the IDB function list. `offset` and `count` select the function page. `finding_offset` and `limit` page through its findings. Follow `next_finding_offset` on the same function page before advancing to `next_offset` with `finding_offset=0`. Counts cover the selected function page. Check `errors` for addresses the scanner could not inspect. Finish paging before editing the IDB because a new call reads current state.

To find unnamed globals throughout the database, send `{"instance_id":"<id>","kinds":"globals","count":100}`. This walks defined data items, including unreferenced objects. It skips alignment, stack segments and ordinary string literals. Objects with a missing name or a generated data label such as `dword_401000` produce a `global_name` defect. Each finding carries the object's `global_ea`. In a function scan, `ea` identifies a use in the pseudocode. In the standalone globals scan, `ea` identifies the object and `function` is null. Exhaust `next_finding_offset`, then pass `next_global_start` as `global_start` and reset `finding_offset` to zero. A page with no findings can still have a continuation. Pass `global_ea` as `rename.batch.data.old` to name an object that has no symbol.

To check a repair, rescan the same functions and inspect the new `decompile` output. A zero count means the enabled rules found no candidates. Distinguishing two plausible field names or establishing a function's purpose can require caller or format evidence. The [scanner](../src/ida_multi_mcp/ida_mcp/api_decomp_scan.py) and [live recovery regressions](../tests/test_decomp_scan_gui.py) cover this workflow. The live tests build disposable x86 and x64 DLLs, apply repairs through MCP and reopen saved snapshots. For headless tests, set `IDA_HEADLESS=1` and `IDADIR` and use a Python interpreter with `idapro` installed. For a GUI run, clear `IDA_HEADLESS` and set `IDA_GUI` to the executable. Set `MSVC_X86_BIN` to the directory containing the x86-targeting `cl.exe` and `link.exe`. The x64 sample uses the sibling `x64` directory or `MSVC_X64_BIN`. Then run `python -m pytest tests/test_decomp_scan_gui.py`.

## C++ ABI evidence

`cpp_evidence` reads the current IDB. Call `analysis_wait` first so function entries and references are available. Start with a small discovery page. Copy each non-null `next_start` into `start`, including after pages with an empty result list. The default `auto` scope pages through tables, then named artifacts (`symbols:`). The final `unwind:` phase reads the exception index on little-endian AArch32 ELF, TI C6000 ELF and x64 PE. On x86 PE it searches aligned words in data segments for Microsoft FuncInfo headers.

```json
{"instance_id":"<id>","scope":"tables","count":4096,"limit":8}
```

Pass a returned table address to inspect its evidence, method slots, code references and available base descriptors. Ordinary address points refer to the first method pointer. GNU 2, Cfront, TenDRA and the tested Metrowerks EABI use a header address stored in the object. Their results identify the first slot separately. For an Itanium `_ZTV` group symbol, use `scope="symbols"` to inspect the group.

```json
{"instance_id":"<id>","addr":"0x401000","limit":8}
```

- **RTTI.** An `*_rtti` result identifies a validated ABI layout. Microsoft results expose the complete-object locator, class hierarchy and PMD base displacements. Itanium results expose the type descriptor, offset to top and available base edges. On MIPS32 ELF and linked TI C6000 EABI ELF the parser reads the table pointers, base offsets and flags in either byte order. TI relocatable objects can retain table symbols while their pointers are unresolved in IDA. Inspect a linked image for the base layout and method targets. On big-endian PowerPC32 it checks the table layout for both Metrowerks and Itanium RTTI. Watcom, Digital Mars and Metrowerks return the base lists their runtimes store. These lists can omit intermediate edges or inaccessible bases. Borland classic and GNU 2 use their own descriptors. A supplied `object_addr` must hold an initialized complete object in the IDB with the expected vfptr. Where the ABI permits it, the tool uses the object's pointers to resolve virtual-base offsets.
- **Clang relative vtables.** On little-endian x86-64, AArch64 and RISC-V ELF64, `scope="tables"` checks four-byte boundaries automatically. A validated relative table reports `slot_encoding="relative32"`, `slot_stride=4` and `rtti_proxy`. Each populated slot reports its signed `relative_offset` in bytes. Add it to the table's `address` to obtain the method `target`, including for slots after index zero. The proxy holds the native-width pointer to `type_descriptor`. Virtual-base offsets in the table are signed 32-bit values. In `scope="function"`, a relative indirect call reports its slot index when the decompiler shows the same address point supplying both the origin and the signed offset. [Table reader](../src/ida_multi_mcp/ida_mcp/cpp_rtti.py) · [MCP recovery tests](../tests/test_cpp_artifacts_gui.py)
- **Windows IA-64.** In PE32+ images with a Global Ptr directory, a method slot contains the address of a two-word function descriptor. `function_descriptor` gives its address, `target` the executable entry, and `global_pointer` the second word checked against the image's Global Ptr. Pass either address to `scope="function"`. A query by descriptor returns the entry in `analyzed_address` even when IDA has not created a function there. An `ia64_descriptor_call` records the instructions that load the entry and `gp`. A virtual-style call traced to the incoming receiver's table also reports `slot_index` and the byte displacement `slot_offset`. Single-bundle receiver thunks expose the signed `this_adjustment` and the branch destination in `thunk_target`. Use `scope="throw"` on the address from a `throw_info_reference` to enumerate catchable types. Where present, `destructor_descriptor` and `copy_function_descriptor` identify the descriptors and `destructor` and `copy_function` give the executable entries. These queries work without a decompiler. [IA-64 reader](../src/ida_multi_mcp/ida_mcp/cpp_ia64.py) · [Linker-map tests](../tests/test_ia64_cpp_gui.py)
- **PA-RISC ELF32.** In linked big-endian GNU executables, `raw_target` is the tagged pointer stored in the slot. Subtract two to get the `function_descriptor` address. `target` is the code entry and `global_pointer` is the module data pointer. For a procedure label awaiting dynamic binding, the reader checks the corresponding `R_PARISC_IPLT` relocation. On GNU 3.0 images the reader also checks the imported runtime vtable named by the RTTI field's DIR32 relocation. Function scope accepts the tagged pointer, descriptor address or code entry. It recognizes the two tested versions of the GNU indirect-call helper, including in stripped binaries, and reports a slot index when the preceding loads show a table lookup. [Procedure-label reader](../src/ida_multi_mcp/ida_mcp/cpp_hppa.py) · [Compiler checks](../tests/test_cpp_artifacts_gui.py)
- **AIX PowerPC XCOFF32 and XCOFF64.** In a relocatable object with a named `TOC` anchor, `function_descriptor` is the address stored in the method slot, `target` is the code entry and `toc` is the module anchor. The parser checks the two IDA fixups against the stored addresses and requires a zero environment word. Function queries accept the descriptor or entry. A virtual call that loads the entry and r2 from the same descriptor reports `xcoff_descriptor_call` and the slot index when the instructions establish it. A descriptor loaded directly from a field of the first argument yields an `indirect_call` with `descriptor_field_offset`. [IBM XCOFF format](https://www.ibm.com/docs/en/aix/7.3.0?topic=formats-xcoff-object-file-format)
- **PowerPC64 ELFv1.** On a big-endian linked ELF with an `.opd` section, a method slot's `function_descriptor` is the stored pointer, `target` is the executable entry, and `toc` is the saved r2 value. The reader needs the first two 64-bit descriptor words. You can pass either the descriptor or the code address to `scope="function"`; a query by descriptor returns the code entry in `analyzed_address`. A `ppc64_descriptor_call` observation ties the CTR and TOC loads to the same descriptor and reports the virtual slot when it can follow the receiver's table. `decomp_scan` can trace that call back to the declared callback field. For a decoded adjusting entry, `thunk_target` is the destination of its branch or call, `thunk_transfer` is `tail_jump` or `call`, and `vcall_offset` locates a virtual adjustment within the table. [Descriptor and call reader](../src/ida_multi_mcp/ida_mcp/cpp_ppc64.py) · [Adjusting entry reader](../src/ida_multi_mcp/ida_mcp/cpp_adjusting_entry.py)
- **Pointers to members in ELF.** Use `scope="member_pointers"` to discover pointer-to-member RTTI. Pass back `next_start` with the same scope to continue. Each result names the owner class and the pointee type category. An exact descriptor address also works in `auto` scope. To decode a particular value, pass the descriptor in `addr` and the address of the stored value in `member_value`. The caller supplies the association between value and type. Uninitialized IDB bytes cannot establish a value. [Value and RTTI reader](../src/ida_multi_mcp/ida_mcp/cpp_member_pointer.py)
- **Reading the value.** A data member reports its signed byte offset. Zero can designate the first field and −1 encodes null. A method reports the receiver adjustment and either its direct code target or its virtual slot byte offset. `virtual_tag_word` identifies where the ABI stores the virtual flag. Supply the owner subobject in `object_addr` to resolve a field address or follow the adjusted receiver's vtable. For a virtual method, the returned slot index uses the actual table stride, including four-byte Clang relative entries. The resolved `target` can be a thunk. [Itanium member-pointer layout](https://itanium-cxx-abi.github.io/cxx-abi/abi.html#member-pointers) · [Arm C++ ABI](https://github.com/ARM-software/abi-aa/blob/main/cppabi64/cppabi64.rst#representation-of-pointer-to-member-function)

```json
{"instance_id":"<id>","scope":"member_pointers","start":"0x402000","count":256,"limit":8}
```

```json
{"instance_id":"<id>","addr":"0x402110","member_value":"0x4040c0","object_addr":"0x500000"}
```

- **Pointers to members in Windows PE.** On x86 and x64, `scope="member_pointers"` scans for Microsoft `ThrowInfo` records whose first catchable type is a pointer to a method or data member. Each row gives the throw-record address, type descriptor, demangled signature, size and possible representations. To read a value, pass the throw-record address in `addr` and the storage address in `member_value`. The two addresses must refer to the same type. For methods the reader reports the code entry, signed receiver adjustment, and any unambiguous virtual-base fields. On x64 a 16-byte value can use either the multiple- or virtual-inheritance representation. The reader returns both candidates and omits the ambiguous field.
- **PE data-member values.** `member_offset` is a signed 32-bit field displacement. The four-byte representation can encode a null pointer as either 0 or −1. When one of those values is ambiguous, pass the address of a known null of the same declared type in `member_null`. A resolved null reports `kind="null_data_member"`. For an initialized owner subobject, `object_addr` requests the final `member_address`. The 12-byte general representation contains its own vbptr offset. The eight-byte virtual representation obtains the missing vbptr offset from a matching complete object's RTTI when the hierarchy identifies a unique location. Otherwise the result gives an `unresolved_reason`. [Compiler results](compiler-test-matrix.md#pointers-to-data-members-and-member-functions)
- **Virtual method entries.** When the entry loads the receiver's vftable and tail-jumps through a fixed slot, the result also includes `slot_index` and `slot_byte_offset`. The reported `entry` is the code address stored in the pointer. The runtime override depends on the receiver. These queries read IDB bytes, so a value filled during startup requires initialized bytes from runtime to reproduce its live value. [PE reader](../src/ida_multi_mcp/ida_mcp/cpp_msvc_member.py) · [Compiler checks](compiler-test-matrix.md#pointers-to-data-members-and-member-functions)

```json
{"instance_id":"<id>","scope":"throw","addr":"0x140003044","member_value":"0x140004020"}
```

```json
{"instance_id":"<id>","scope":"throw","addr":"0x140003070","member_value":"0x140004030","member_null":"0x140004060","object_addr":"0x140004100"}
```

- **Covariant returns.** A base-class call may need two pointer conversions. `this_adjustment` applies to the receiver before the call. `return_adjustment` applies to the returned pointer. Both are signed byte displacements. For virtual bases, `vcall_offset` locates another signed displacement in the receiver's vtable and `return_vbase_offset` locates one in the result object's vtable. For example, a fixed receiver adjustment of −8 and a fixed return adjustment of +32 apply to different objects. A slot or a symbol detail with `adjustment_evidence="itanium_symbol"` reports the offsets encoded in the thunk name. `implementation_target` identifies the resolved override. For recognized PowerPC64 ELFv1 instructions, `thunk_target` gives the immediate transfer destination, which can be a result-adjustment helper. `return_adjustment_evidence="ppc64_instructions"` and `return_null_preserved=true` require a checked zero test, branch and epilogue. [Compiler and runtime checks](../tests/test_cpp_covariant_gui.py)
- **RISC-V ELF64.** In an Itanium table, an RV64 slot can identify an adjusting entry from its instructions. `target` is the entry in the table and `thunk_target` is the implementation reached by its tail jump. A fixed adjustment is in `this_adjustment`. For a virtual adjustment, `vcall_offset` locates the signed displacement in the receiver's vtable relative to its address point. `thunk_evidence="riscv_instructions"` identifies a decoded instruction sequence and works on stripped binaries. [Instruction reader](../src/ida_multi_mcp/ida_mcp/cpp_adjusting_entry.py) · [Itanium virtual calls](https://itanium-cxx-abi.github.io/cxx-abi/abi.html#vcall)
- **TenDRA i386 ELF.** A validated table reports `evidence="tendra_rtti"` and `slot_encoding="tendra_mptr"`. Each eight-byte slot holds a signed receiver adjustment and a method pointer. `vfptr_offset` locates the table pointer in the complete object. Pass an initialized `object_addr` to resolve shared virtual bases. An exact type descriptor exposes qualified subtypes, array bounds, or a function's linkage, return type and parameters. With `scope="member_pointers"`, supply `member_value` to read a field offset or a direct or virtual method. For a virtual method, supply the owner subobject in `object_addr` to resolve the target and adjusted receiver. In function scope, named TenDRA runtime calls report the validated target type for a cast, throw or catch. A throw can also give the destructor address. [TenDRA reader](../src/ida_multi_mcp/ida_mcp/cpp_tendra.py) · [Headless regression](../tests/test_tendra_gui.py)
- **SuperH SH-4 ELF.** On linked ELF32 images of either byte order, `scope="function"` traces loads from the incoming r4. A virtual-style call reports `slot_index` and `slot_offset`. A callback loaded from a field reports `field_offset`. The branch samples its target before the delay slot and passes the receiver after it. `transfer` distinguishes a call from a tail jump. When IDA has marked the referenced entry as code but has no function, `function_bounds_evidence: referenced_code` indicates that the reader used the existing instructions to infer the bounds. Itanium slots can report `sh_instructions` for a fixed or vcall-based receiver adjustment. GNU 2 getters use the values passed in r4–r7 to verify descriptor storage, the encoded name and the base array.
- **Motorola 680x0 ELF.** On big-endian ELF32, discovery checks each two-byte boundary for tables of four-byte pointers. The Itanium reader can use an ELF copy relocation to identify a runtime vtable when IDA displays another name at its address. In function scope, `m68k_dispatch` observations identify the receiver load, slot index, byte offset and transfer (`call` or `tail_jump`). When the code compares the slot with a known address and branches directly to that same address on a match, `fast_path_target` gives the direct destination. These observations use the IDA instructions and work without pseudocode.
- **Method records and candidates.** On AArch32, method slots report the stored pointer in `raw_target`, its ARM or Thumb `instruction_set`, and the IDA code address in `target`. GNU 2 x86 ELF, Motorola 680x0 ELF, SuperH ELF and DJGPP DOS COFF tables report `slot_encoding` and `slot_stride`. A 4-byte thunk slot points to code. An 8- or 12-byte non-thunk record also gives its signed `this_adjustment` and the address of the embedded method pointer in `pointer_ea`. EGCS and GCC 2.95 use named getters and type storage. On 680x0, the reader follows `PEA` arguments and resolves an address register loaded by `LEA` when the optimized getter pushes it instead. If an optimizer inlines a base initializer into another getter, the base can report the verified `type_initializer` call address. The tested MinGW GCC 2.95.3 PE32 `-fhuge-objects` build uses a 16-byte stride. Its signed 32-bit receiver adjustment is at byte 0 and its four-byte code pointer at byte 8. The next record begins after four bytes of trailing padding. A separate getter, when present, appears in `type_getter`. GCC 2.7 returns the `type_descriptor` and the `type_initializer` call that populated it at startup. Its named `TD.*` descriptor and constructor arguments provide the base list and access flags. Named Cfront tables expose the method target and signed `this_adjustment` for each record. Symbol-only evidence identifies the compiler-emitted name. For RTTI-free function arrays, `include_candidates=true` enables a structural check. For the tested 16-bit DOS models it requires an instruction that stores the near table offset. Small and compact models have `near16` method slots. Medium and large use `far16:16` slots, each with a relocated selector and segment offset that resolve to code. Candidates carry no inferred class hierarchy.
- **Symbols.** Use `scope="symbols"` for named artifacts such as VTTs, construction vtables, thunks, guard variables, deleting destructors and runtime helpers. Missing symbols limit this search. Addresses validated from binary RTTI remain available through `scope="tables"`.
- **Functions.** With `scope="function"` and `addr`, inspect Hex-Rays observations such as a receiver field access, table store, indirect member call, or a call involving a newly allocated object. Where IDA resolves an entry thunk, `analyzed_address` identifies the body inspected. An indirect call may also dispatch through an ordinary callback table. Constructor and destructor roles require additional evidence.
- **Static object destruction.** For a call to `__cxa_atexit` or `__aeabi_atexit`, function inspection reports `registration_api` and the statically resolved `callback`, `object_address` and `dso_handle`. The two interfaces use different argument orders. On x86-64 ELF, Open64 registers a wrapper with a null object argument. When that wrapper passes a fixed object to a single direct call, `callback_callee`, `callback_object` and `callback_callsite` identify the target, object and instruction inside the callback. A plain `atexit` call reports an exit callback. A callback loaded from a mutable pointer has no fixed target in the result. Inspect the returned runtime `target` with `scope="symbols"` to page through its direct code references, including jumps to a thunk. [Itanium C++ ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi.html#dso-dtor) · [Arm C++ ABI](https://github.com/ARM-software/abi-aa/blob/main/cppabi32/cppabi32.rst)
- **TI C6000 exception handling.** On linked C6000 EABI ELF, `scope="unwind"` reads `.c6xabi.exidx` in the database byte order. Pass an index entry or a covered instruction to inspect a record. Compact records expose the unwind encoding and any stored catch or cleanup scopes. PR3 and PR4 also report the stack increment or frame-pointer restore, register mask and return register. Each scope includes its protected interval and landing pad when applicable. A typed catch carries the encoded static-base displacement. The tool adds the descriptor address and type name when it can resolve the module's static base and validate the RTTI. A generic personality exposes its address. [TI C6000 EABI, chapter 11](https://www.ti.com/lit/an/sprab89b/sprab89b.pdf#page=89)
- **ARM exception handling.** Use `scope="unwind"` on little-endian AArch32 ELF. Omit `addr` to enumerate the index, or pass an exact index entry or a covered instruction. Each entry gives its code range and model. The same range may cover multiple functions. External records expose `extab`. Compact records expose the encoded `unwind_bytes` and available `scopes` for cleanups, typed catches, catch-all, propagation barriers and exception specifications. For an identified GNU C++ personality, `call_sites` gives protected ranges, landing pads and action chains. A typed catch includes its name when the type descriptor validates. An unidentified generic personality yields its address and index range only. [Arm EHABI specification](https://github.com/ARM-software/abi-aa/blob/main/ehabi32/ehabi32.rst)
- **Windows x86 exception handling.** With `scope="unwind"`, omit `addr` to discover FuncInfo records or pass a FuncInfo address, a registration handler, or an instruction in a function that installs one. The result gives `format_version`, typed and catch-all handlers, try-state bounds, cleanup actions and any instruction-to-state map. For a function query, the decoder checks the first 40 instruction or data heads in the primary function range for a handler reference and follows the registration store to `FS:[0]`. A match reports the function, reference, store, registration handler and dispatcher addresses. Discovery charges one unit of `count` per aligned word. Full map validation occurs on an address query. [Win32 decoder](../src/ida_multi_mcp/ida_mcp/cpp_x86_eh.py)
- **Windows x64 exception handling.** Use `scope="unwind"` to enumerate the PE exception directory. For details, pass a covered instruction or the address of a 12-byte `RUNTIME_FUNCTION` entry. The result gives the exclusive end of the range, unwind record and available handler data. Microsoft FH3 and FH4 records expose typed and catch-all handlers, their code targets, try-state bounds, cleanup actions and instruction-to-state mappings. FH4 catch records also give their encoded continuation addresses. A different language handler, including C structured exception handling, retains its own personality address. The result reports `metadata_error` if a recognized C++ format contains an invalid map. FH4 requires an identifiable handler. [Microsoft x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170) · [Microsoft FH4 format](https://devblogs.microsoft.com/cppblog/making-cpp-exception-handling-smaller-x64/)
- **Itanium ABI throw types.** For a call to `__cxa_throw`, `scope="function"` returns a fixed `type_descriptor` when the argument gives one. `type_evidence="type_info"` means the descriptor bytes establish the name and kind. An imported RTTI symbol can supply the name with `type_evidence="symbol"`. A fixed destructor appears as a code address, and `null` represents an explicit zero argument. If an optimizer merges throw sites and the type local is used only by this call, `type_candidates` lists up to eight named descriptors found in its direct assignments. A runtime-supplied argument has no corresponding fixed field. [Itanium C++ exception ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi-eh.html)
- **Windows x86, x64 and IA-64 throw types.** Inspect a throwing function with `scope="function"`. A `throw_info_reference` observation points from an instruction in the function to a validated Microsoft `ThrowInfo`. Follow its `throw_info` address with `scope="throw"` to read the thrown type, destructor and each catchable conversion. Each conversion gives the target type, its copy routine when present and the three signed PMD displacements. A nonnegative `pdisp` locates the object's vbptr, and `vdisp` selects the byte offset in the vbtable. The final virtual-base offset depends on the object. `scope="throw"` also works directly with a known record address, including in an IDB without pseudocode.
- **Pagination.** `count` is the discovery budget (1–16,384) and `limit` caps each returned list (1–100). For exact-address detail, pass each `next_offset` back as `offset` with the same address. Preserve the tool's cursor and object address across pages.

For example, to find the protected ranges and handlers covering an ARM instruction, pass the instruction address to the unwind query and follow any returned `next_offset` with that same address.

```json
{"instance_id":"<id>","scope":"unwind","addr":"0x10542","limit":4}
```

The command leaves IDB changes to the caller. It can provide evidence for field offsets, stack or heap use, and class relationships. Whole-program lifetime inference, erased source-level field names, automatic insertion of dynamic call edges and UML export remain outside its coverage. The matrix specifies the evidence that each target produced. [Compiler test matrix](compiler-test-matrix.md) · [C++ evidence implementation](../src/ida_multi_mcp/ida_mcp/api_cpp.py) · [ARM unwind decoder](../src/ida_multi_mcp/ida_mcp/cpp_arm_eh.py) · [Windows unwind decoder](../src/ida_multi_mcp/ida_mcp/cpp_win_eh.py) · [Microsoft throw records](../src/ida_multi_mcp/ida_mcp/cpp_msvc_throw.py)

## Batch warning review

Pass `warnings_only=true` to `analyze_batch` to freshly decompile each supplied function. The one-element result list contains the request count, successful count, warning-bearing functions and separate per-address failures. The response omits pseudocode.

## Local variables

Call `list_locals(addr)` for names, types, storage and per-function local IDs. Page with `offset` and `count`. Pass the ID as `local_id` in a `set_type` edit with the same function address and a `ty`. A unique current `variable` name also works. A stale or ambiguous selection returns an error. Success requires a fresh decompilation that confirms the saved type. After a verification error, inspect the current locals before retrying.

## Comparing analysis snapshots

Create a `py_context`, then call `analysis_snapshot(action="capture", context_id=ctx, addrs=[...])`. After editing the IDB, use `action="compare"` with the same context and omit `addrs`. Each changed function lists the affected sections: prototype, locals, layouts of structures or enums seen on local variables or expressions, call-site types, warnings and rendered pseudocode. The context retains compressed section data. To inspect one function, call `analysis_snapshot(action="details", context_id=ctx, addrs=["0x420020"])`. Changed locals include their definition addresses and before/after types; changed pseudocode is a unified diff. The comparison decompiles the selected functions again even when their bytes are unchanged.

Each context holds one baseline. A successful capture replaces it. Failed captures preserve the previous baseline, and comparisons report unavailable functions separately. Resetting or deleting the context or closing the database releases the baseline.

## Structure fields

Read `ida://struct/{name}` for exact `bit_offset` and `bit_size` alongside byte offset and size. For `set_type`, send an edit such as `{"kind":"field","struct":"Channel","field":"state","expected_type":"void *","ty":"State *","preview":true}`. Changes list the old and new bit offset, bit width and type. Omit preview to apply. Layout changes require `allow_resize=true`; IDA can reject overlaps. The plugin checks the current member type before applying and rereads the complete layout afterward.

`read_struct` reports a bitfield's position in bits from the start of the record and its width in `bit_offset` and `bit_size`. The byte `size` still describes the declared storage type. The value contains the extracted hexadecimal bits and the signed or unsigned decimal interpretation, such as `0x2F (-17)` for a signed six-bit field. Zero-width alignment entries have a null value. IDB reads use IDA's byte validity mask to zero-fill gaps and preserve initialized `0xFF` bytes.

## Selecting a union member

Call `union_selection(addr)` with an instruction address. Each visible union access has an expression ID, pseudocode line, selected member index and candidate members. To apply, send the same address, the current `expression_id` and a `member_index` from that expression. Reinspect after an edit. Hex-Rays stores selections per instruction; if it cannot reproduce the requested member without changing unrelated accesses at that address, the plugin restores the previous selection. A successful edit returns the verified pseudocode line.

`decomp_scan` checks the selected union member for a placeholder name. A placeholder on another member at the same offset does not produce a finding. For local variables, `rename` confirms the new name at the same definition and storage location after decompilation. A failed verification returns an error for that entry and restores its previous local settings.
