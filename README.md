# ida-multi-mcp

This fork of [MeroZemory/ida-multi-mcp](https://github.com/MeroZemory/ida-multi-mcp) fixes bugs in individual MCP tools and adds features for recovering code in IDA.

- **Find gaps in decompiled code.** Flag unnamed globals, missing prototypes and suspicious field accesses. Inspect C++ vtables and RTTI.
- **Reuse work across builds.** Match functions and transfer names, types, structures, enums and comments between IDA databases.
- **Run longer analyses.** Keep Python state across calls and cancel a specific queued or running operation.
- **Make edits more reliable.** Preview type changes, verify local renames and search for UTF-8 strings without opening IDA dialogs.

Tested on **IDA Pro 9.2** with Hex-Rays. [Compiler test matrix](docs/compiler-test-matrix.md)
