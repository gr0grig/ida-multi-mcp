# 06. Tool Discovery and Schema Federation

Last updated: 2026-12-02

## Governance Alignment
- Authority order: `docs/.ssot/contracts/*` -> `docs/.ssot/PRD.md` -> `docs/.ssot/decisions/*` -> this document.
- Contract reference: [Tool Contract v1.1](../contracts/tool_contract.md).
- This document explains architecture and does not redefine contract semantics.


## Sources
- Static schema: `src/ida_multi_mcp/ida_tool_schemas.json`, generated from the current IDA tool docstrings and annotations
- Management and orchestration tools: registered by `src/ida_multi_mcp/server.py`
- Dynamic schema: `tools/list` from the connected IDA instance

## Federation Rules
- Inject `instance_id` as a required field into every IDA tool's inputSchema
- Add a single-thread warning to descriptions of `py_eval` and `list_funcs`
- If outputSchema is not an object, wrap with `{result: T}` to force object shape

## Visibility Strategy
- Tools remain visible via the static schema even without IDA
- Bundled tools retain their installed canonical descriptions and schemas even when an older peer responds first. Dynamic discovery adds peer extension tools. See the [schema rules](../contracts/tool_contract.md#schema-rules), implemented by `IdaMultiMcpServer._refresh_tools` in `src/ida_multi_mcp/server.py` and checked by `tests/test_static_tool_schemas.py`.
- Python context semantics are defined in the [Tool Contract v1.1](../contracts/tool_contract.md#python-execution-contexts); the served descriptions come from `src/ida_multi_mcp/ida_mcp/api_python.py` and the generated catalogue.

## Extension Tools
- `api_debug` is extension-gated via `@ext("dbg")`
- Debug tools can be hidden from the default usage flow

