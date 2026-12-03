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
Terminate a headless idalib session owned by this manager and remove it from the registry after the worker exits. A different manager returns an ownership error.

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

- `decompile(addr, match="Value_Let", occurrence=2, context_lines=3)` returns a window around the second matching line. Alternatively, pass `at_ea` for an exact instruction address with a mapped Hex-Rays tree item. `matching_lines` counts distinct lines. An unavailable occurrence returns empty code. Line numbers start at one.
- `diff_before_after(..., format="unified", context_lines=2)` returns a unified diff after the requested action. An unchanged listing returns `changes_detected: false`. The default `full` format returns both listings.
- `py_eval(..., context_id=ctx, save_as="rows")` stores the native Python result and returns a bounded `summary`. For built-in lists, tuples and dictionaries the preview contains up to three items (keys for dictionaries). Nested containers are represented by type. Read a subset later with `py_eval(code="rows[:5]", context_id=ctx)`. Printed output is still returned separately.
- Text results preserve Unicode directly. Cache offsets count characters in the serialized JSON.

Pass the target `instance_id` with each call. Implementation and schemas are in [the IDA tools](../src/ida_multi_mcp/ida_mcp/) and [the bundled catalogue](../src/ida_multi_mcp/ida_tool_schemas.json).

## Batch warning review

Pass `warnings_only=true` to `analyze_batch` to freshly decompile each supplied function. The one-element result list contains the request count, successful count, warning-bearing functions and separate per-address failures. The response omits pseudocode.

## Local variables

Call `list_locals(addr)` for names, types, storage and per-function local IDs. Page with `offset` and `count`. Pass the ID as `local_id` in a `set_type` edit with the same function address and a `ty`. A unique current `variable` name also works. A stale or ambiguous selection returns an error. Success requires a fresh decompilation that confirms the saved type. After a verification error, inspect the current locals before retrying.

## Comparing analysis snapshots

Create a `py_context`, then call `analysis_snapshot(action="capture", context_id=ctx, addrs=[...])`. After editing the IDB, use `action="compare"` with the same context and omit `addrs`. Each changed function lists the affected sections: prototype, locals, layouts of structures or enums seen on local variables or expressions, call-site types, warnings and rendered pseudocode. The context retains compressed section data. To inspect one function, call `analysis_snapshot(action="details", context_id=ctx, addrs=["0x420020"])`. Changed locals include their definition addresses and before/after types; changed pseudocode is a unified diff. The comparison decompiles the selected functions again even when their bytes are unchanged.

Each context holds one baseline. A successful capture replaces it. Failed captures preserve the previous baseline, and comparisons report unavailable functions separately. Resetting or deleting the context or closing the database releases the baseline.

## Structure fields

Read `ida://struct/{name}` for exact `bit_offset` and `bit_size` alongside byte offset and size. For `set_type`, send an edit such as `{"kind":"field","struct":"Channel","field":"state","expected_type":"void *","ty":"State *","preview":true}`. Changes list the old and new bit offset, bit width and type. Omit preview to apply. Layout changes require `allow_resize=true`; IDA can reject overlaps. The plugin checks the current member type before applying and rereads the complete layout afterward.

## Selecting a union member

Call `union_selection(addr)` with an instruction address. Each visible union access has an expression ID, pseudocode line, selected member index and candidate members. To apply, send the same address, the current `expression_id` and a `member_index` from that expression. Reinspect after an edit. Hex-Rays stores selections per instruction; if it cannot reproduce the requested member without changing unrelated accesses at that address, the plugin restores the previous selection. A successful edit returns the verified pseudocode line.
