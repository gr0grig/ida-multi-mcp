# Working with IDA through ida-multi-mcp

## Select the database

1. Call `list_instances()`. Verify the IDB path, input identity, architecture and image base before interpreting addresses. Pass the selected `instance_id` on routed calls, especially when comparing modules.
2. On a newly opened binary, call `analysis_wait` before surveying it. While analysis is running, functions, references and strings can be INCOMPLETE. Repeat a timed-out wait and recheck after edits that queue analysis. Use `analysis_status` for a nonblocking check.
3. Call `survey_binary` for an overview. If comparing another build or emulating instructions, verify the input hash and use the bytes of the build under review.

## Recover the code

1. Start with recognizable library and runtime code. Use imports, symbols, signatures, strings, RTTI and call relationships to identify the library, compiler, version and ABI. Look for matching source and headers in official upstream repositories, tagged releases and SDKs. Compare constants, control flow, parameter usage and error paths before applying a name or declaration. Record the source revision and file for a confirmed match. Mark a probable match as tentative.
2. Recover function boundaries, thunks, calling conventions, parameter and return types, hidden arguments, register locations, and nonreturning paths. Verify prototypes at callers. For callbacks, trace registration, pointer storage and indirect invocation.
3. Recover structs, nested records, unions, enums, flag masks, bitfields, typedefs and arrays. Check field offsets, signedness, alignment, padding, stride and object bounds against instructions and stored data. Recover names, types and initialization for globals, static objects and thread-local storage.
4. For C++ use `cpp_evidence` to investigate classes, base subobjects, virtual inheritance, constructors, destructors, vtables, RTTI and receiver adjustments. Confirm slot types and targets at real call sites.
5. Recover local variable and parameter types, widths, signedness, pointer depth, stack layout and lifetimes. Preserve existing local variable and parameter names, including generated names. Rename them only when the user explicitly requests it. Use a comment to explain a role or register reuse.
6. Follow application code from entry points and callbacks to observable results. Verify state changes, ownership, synchronization, error paths and boundary conditions. Compare `decompile` with `disasm` when casts, overlapping locals, x87 stack state or SIMD lanes make the pseudocode ambiguous.

## Verify and save

Use `read_struct`, `get_global_value`, `get_int`, `get_bytes` and `get_string` to check layout and values. For an external address, examine the matching module's database. Distinguish zero-filled storage from unavailable bytes.

Run `decomp_scan` for function findings and a separate `kinds="globals"` pass. Inspect errors. Exhaust `next_finding_offset` before advancing `next_offset` or `next_global_start`, then reset the finding offset. An empty page can have a continuation. A clean scan covers only the selected rules and range.

Preview edits when the tool supports it. Re-decompile affected functions and callers, verify changed fields against representative objects, and use `idb_save` to persist edits. Report what was verified, the evidence used and any remaining uncertainty.

## Keep requests small

IDA queues analysis calls on each instance's main thread. Use batch and query tools, `decompile(match=...)` or `decompile(at_ea=...)` for a window, and `decompile_to_file` for bulk output. For truncated JSON, append `get_cached_output` chunks starting at the offset in the truncation notice. When starting from a structured preview, read the cache from offset zero.

`py_eval` starts with a fresh namespace by default. To reuse variables and imports, call `py_context(action="create", name="recovery", instance_id=...)` and pass its `context_id` to subsequent evaluations. Contexts belong to one open database, survive client reconnections and end when the database closes or switches.

To cancel an operation, send `notifications/cancelled` with its original client request ID. Cancellation is cooperative. Changes already applied remain in the database.
