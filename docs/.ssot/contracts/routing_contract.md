# Routing Contract

Last updated: 2026-12-02
Version: v2.1

## Authority
This contract defines the required inputs and error shape for IDA tool routing requests.

## Rules
- Every IDA tool call must include `instance_id`.
- If missing or invalid, the response must contain the following fields:
  - `error`
  - `hint`
  - `available_instances` (when applicable)

## Loaded Input Identity
- Before forwarding, compare the registration's `input_fingerprint` and normalized module name with `ida://idb/identity`.
- `input_fingerprint` is an IDB-stored original-input digest: `{algorithm: "sha256" | "md5", digest: <hex>}`. Prefer SHA-256; MD5 is a compatibility fallback, not a collision-resistant security guarantee.
- Missing, malformed, unavailable, or mismatched identity blocks forwarding with `error` and a recovery `hint`. Legacy registrations must be recreated after updating/restarting the plugin; managed sessions must be reopened.
- Successful identity reads may be cached for five seconds, bound to the endpoint and registration identity. Changes within that interval and changes after verification but before execution remain outside this guard's guarantee.
- Identity describes the input recorded by IDA, not subsequent IDB edits or replacement of the original file on disk. Do not hash the current disk file as a substitute for the loaded input.
- Similarity indexes require an IDB-provided input digest; path plus function count is not an acceptable fallback key.

## Traceability
- Implementation: `src/ida_multi_mcp/router.py`
- Error envelope shaping: `src/ida_multi_mcp/server.py`
- Digest normalization and IDB reads: `src/ida_multi_mcp/identity.py`
- Identity resource: `src/ida_multi_mcp/ida_mcp/api_resources.py`
- Identity transport: `src/ida_multi_mcp/health.py`
- Similarity index keys: `src/ida_multi_mcp/tools/similarity.py`

## Request Cancellation
- A client `notifications/cancelled` notification targets the matching in-flight `tools/call`, including calls queued behind a saturated stdio worker pool.
- The central handler binds that request's cancellation event for the whole call, including local tools that perform several routed operations. A cancelled call must not start subsequent IDA operations.
- Every forwarded operation has a globally unique downstream request ID, separate from the client's request ID. Cancellation is sent to the captured endpoint with that exact downstream ID, never via an active-instance pointer or a shared constant ID.
- Notification delivery is retried until the forwarded response completes, covering the race where IDA has not registered the operation yet. Finished calls release their cancellation tracking.
- The IDA main-thread operation cooperatively observes its request event and its native SDK cancellation flag. A queued cancelled operation does not set the process-global native flag; finishing an operation clears that flag and disables its watchers before a later operation starts.
- Cancellation is reported with JSON-RPC code `-32800`. It does not roll back mutations or files already produced, and it does not forcibly terminate IDA or uninterruptible native code.

Implementation and verification: `src/ida_multi_mcp/server.py`, `src/ida_multi_mcp/router.py`, `src/ida_multi_mcp/vendor/zeromcp/{mcp,jsonrpc}.py`, `src/ida_multi_mcp/ida_mcp/sync.py`, `tests/test_routed_cancellation.py`, and `tests/test_sync_reentrancy.py`.
