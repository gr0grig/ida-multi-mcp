# Working with IDA through ida-multi-mcp

## Select the database

1. Call `list_instances()`. Verify the IDB path, input identity, architecture and image base before interpreting addresses. Pass the selected `instance_id` on routed calls, especially when comparing modules.
2. On a newly opened binary, call `analysis_wait` before surveying it. While analysis is running, functions, references and strings can be INCOMPLETE. Repeat a timed-out wait and recheck after edits that queue analysis. Use `analysis_status` for a nonblocking check.
3. Call `survey_binary` for an overview. If comparing another build or emulating instructions, verify the input hash and use the bytes of the build under review.

## Full recovery checklist

Apply this checklist to each module in scope. Work through known library code first, then recover shared data types and globals before refining the application functions that use them.

- [ ] **Libraries and SDKs.** Identify the runtime, compiler, ABI and likely library versions from symbols, signatures, imports and code. Consult official upstream repositories, tagged releases and SDK headers. Verify constants, branches, argument use and error paths before transferring names or declarations. Record the matching revision and source file. Label tentative matches.
- [ ] **Image layout and entry points.** Identify sections, code, initialized data, BSS, alignment, imports, exports and relocations. Locate startup and shutdown paths, static initializers and TLS callbacks. Inspect referenced undefined addresses, executable gaps and data embedded in code.
- [ ] **Functions and prototypes.** Recover function names, boundaries, shared tails, thunks, inlined code and nonreturning paths. Establish argument order, return type, calling convention, register and stack arguments, variadic calls, hidden receivers and return buffers. Check the declaration against callers and exits.
- [ ] **Structures and unions.** Group accesses by base pointer and offset across constructors, readers, writers and copies. Use allocation sizes, array strides and call arguments to establish object size and alignment. Build a field map with offset, width, evidence-backed name, type, signedness, pointer depth and array extent. Distinguish embedded objects from pointers, nested records from flat buffers, bitfields from independent integers, and padding from meaningful storage. For overlapping fields, verify union alternatives and the discriminator where present. Keep uncertain spans explicit. Apply the type to globals, parameters, locals and members that use it. Verify representative objects with `read_struct` and raw bytes, then re-decompile several independent consumers.
- [ ] **Global names and types.** Inventory named and unnamed globals in each data, read-only and BSS segment, including referenced undefined addresses, file statics, class statics, TLS, flags, handles and callback slots. For each object, establish its start, size, lifetime, initializer, writers and readers. Give it a name that describes its evidenced role and apply the precise scalar, enum, pointer, record, array or function-pointer type. Distinguish a pointer slot from its pointee and a whole object from a field or array element. Verify boundaries against adjacent symbols and accesses. Check static bytes and runtime initialization separately. Revisit callers after renaming or retyping. Record unresolved globals by address with the evidence still needed.
- [ ] **Enums, flags and aliases.** Recover enumerators, values, signedness, bit masks, reserved bits and meaningful typedefs. Apply them at declarations, comparisons, switches and call sites. Confirm that combinations of flags and special sentinel values have the intended meaning.
- [ ] **Classes and C++ metadata.** Recover namespaces, classes, methods, constructors, destructors, base subobjects, virtual inheritance, vtables and RTTI. Use `cpp_evidence` to investigate layouts and compiler-specific artifacts. Verify slot order, overrides, receiver adjustments and method prototypes against constructors and virtual calls.
- [ ] **Callbacks and indirect calls.** Trace registration or assignment through a global, table, local or field to invocation. Type both the stored pointer and the target, including context arguments, return value and calling convention. Identify runtime-selected alternatives and record unresolved targets.
- [ ] **Local variables and parameters.** Recover types, widths, signedness, pointer depth, stack layout and lifetimes. Resolve overlapping stack slots, register reuse and decompiler warnings against the instructions. Preserve existing local variable and parameter names, including generated names. Rename them only when the user explicitly requests it.
- [ ] **Arrays, tables and strings.** Recover element type, count, stride, index range and bounds. Identify jump tables, dispatch tables, lookup tables and sentinels. Check string encoding, byte order, length prefix or terminator. Validate representative values and edge entries against stored bytes.
- [ ] **Control flow and observable behavior.** Trace each application entry point through switches, loops, error handling, exceptions and cleanup. Establish side effects, resource ownership, synchronization and return semantics. Check casts, x87 stack state, precision, rounding and SIMD lanes at the instruction level where relevant.
- [ ] **Cross-module evidence.** For a project split across an executable, DLLs or plugins, consult the other IDA instances for the same project. Use `list_instances` to find the module that defines a symbol or owns its storage. Query each database with its own `instance_id`. Match build identity, architecture and symbol or module-relative address before comparing locations. Use the other module's exports, callers, type definitions, vtables, initializers or actual global bytes to resolve ambiguities. Record the source module and location, then verify the conclusion against the module being restored.

## Verify and save

Use `read_struct`, `get_global_value`, `get_int`, `get_bytes` and `get_string` to check layout and values. For an external address, examine the matching module's database. Distinguish zero-filled storage from unavailable bytes.

Run `decomp_scan` for function findings and a separate `kinds="globals"` pass. Inspect errors. Exhaust `next_finding_offset` before advancing `next_offset` or `next_global_start`, then reset the finding offset. An empty page can have a continuation. A clean scan covers only the selected rules and range.

Preview edits when the tool supports it. Re-decompile affected functions and callers, verify changed fields against representative objects, and use `idb_save` to persist edits. Before declaring full recovery, account for each applicable checklist item by module, including failed decompilations, IDA Problems, unresolved types, globals and indirect calls. Record verified coverage with addresses, source references or tests. Mark absent categories with the basis for that conclusion. Identify outstanding items and the evidence needed to resolve them.

## Keep requests small

IDA queues analysis calls on each instance's main thread. Use batch and query tools, `decompile(match=...)` or `decompile(at_ea=...)` for a window, and `decompile_to_file` for bulk output. For truncated JSON, append `get_cached_output` chunks starting at the offset in the truncation notice. When starting from a structured preview, read the cache from offset zero.

`py_eval` starts with a fresh namespace by default. To reuse variables and imports, call `py_context(action="create", name="recovery", instance_id=...)` and pass its `context_id` to subsequent evaluations. Contexts belong to one open database, survive client reconnections and end when the database closes or switches.

To cancel an operation, send `notifications/cancelled` with its original client request ID. Cancellation is cooperative. Changes already applied remain in the database.
