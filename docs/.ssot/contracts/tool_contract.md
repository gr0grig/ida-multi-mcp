# Tool Federation Contract

Last updated: 2026-12-03
Version: v1.1

## Authority
This contract defines the central MCP server's tool schema federation and large-response handling rules.

## Schema Rules
- IDA tools expose `instance_id` as a required input.
- For client compatibility, the output schema must be object-compatible.
- The installed static catalogue is authoritative for bundled tools' descriptions and schemas. An older connected peer must not remove current documented parameters. Dynamic discovery may add extension tools absent from that catalogue.

## Output Rules
- Large outputs may be served as preview + cache pagination.
- The text serialization preserves Unicode characters directly. Cache offsets measure characters in that serialization.
- Cache retrieval is performed via `get_cached_output` using offset/size.
- The text before the truncation notice is an exact prefix of the cached JSON. The notice gives the next character offset. Concatenating that prefix with the remaining chunks must reproduce the full serialized result, including Unicode and JSON escapes.
- Clients reading only the structured preview can retrieve the full serialized result from offset zero.

## Python Execution Contexts
- `py_eval` without `context_id` uses a fresh namespace; existing stateless callers retain their behavior.
- `py_context(action="create")` creates an explicit isolated namespace and returns an opaque `context_id`. Passing that ID to `py_eval` retains user variables, function globals, mutable objects, and imported IDA modules between calls.
- `py_context` supports `list`, `inspect`, `reset`, and `delete`. Inspection returns names/types without executing stored objects' representations. Reset clears one namespace and its execution counters; deleting or resetting one context does not affect another.
- With a valid context, `py_eval(save_as="rows")` stores the native result under that name after successful execution. Its response includes a bounded summary and an empty result string. Printed output and errors use their usual channels.
- Each context can own one analysis snapshot. Capture publishes a replacement only after all selected functions succeed. Comparison retains the baseline. Reset, delete and IDB closure release it.
- Contexts belong to the owning IDA process and open IDB. Closing the database invalidates all its contexts, including closing and reopening the same file. A changed IDB path or stored input digest also invalidates them before reuse.
- Contexts survive MCP client reconnects while their IDA process/IDB remains open. They are in-memory state, never pickle files or automatic replayable snapshots. At most 32 contexts may exist per IDB.
- Execution uses the same restricted builtins and IDA import policy in both modes. Prebound helpers and builtins are refreshed per call. Main-thread serialization applies to context operations as to all IDA calls.
- Failed or cancelled execution may leave partial Python bindings and IDB mutations. `last_status` reports `new`, `running`, `ok`, `error`, or `cancelled`; it does not imply rollback.

Implementation and verification: `src/ida_multi_mcp/ida_mcp/api_python.py`, `src/ida_multi_mcp/plugin/ida_multi_mcp.py`, `tests/test_python_contexts.py`, `tests/test_py_eval_semantics.py`, and `tests/test_plugin_headless_detection.py`.

## Traceability
- Tool cache/federation: `src/ida_multi_mcp/server.py`
- Served English descriptions: API tool docstrings plus `src/ida_multi_mcp/ida_tool_schemas.json`; verified by `tests/test_static_tool_schemas.py`.
- Cache model: `src/ida_multi_mcp/cache.py`
