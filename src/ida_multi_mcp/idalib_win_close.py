"""Local shutdown notification for a Windows idalib worker without a console."""

import os
import threading
import time

ENV_NAME = "IDA_MULTI_MCP_CLOSE_NAMESPACE"


def _event_name(namespace, pid):
    return rf"Local\ida-multi-mcp-close-{namespace}-{pid}"


def request_close(namespace, pid):
    """Signal an existing worker event. Older workers use the signal fallback."""
    import ctypes
    from ctypes import wintypes
    import _overlapped
    import _winapi

    open_event = ctypes.windll.kernel32.OpenEventW
    open_event.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    open_event.restype = wintypes.HANDLE
    handle = open_event(
        0x0002, False, _event_name(namespace, pid)
    )  # EVENT_MODIFY_STATE
    if not handle:
        return False
    try:
        _overlapped.SetEvent(handle)
    finally:
        _winapi.CloseHandle(handle)
    return True


def watch_for_close(server):
    import _overlapped
    import _winapi

    namespace = os.environ.get(ENV_NAME)
    if not namespace:
        return
    handle = _overlapped.CreateEvent(
        None, True, False, _event_name(namespace, os.getpid())
    )

    def wait():
        try:
            _winapi.WaitForSingleObject(handle, _winapi.INFINITE)
            # A startup timeout can arrive before serve() has bound its socket.
            while not server._running:
                time.sleep(0.05)
            server.stop()
        finally:
            _winapi.CloseHandle(handle)

    threading.Thread(target=wait, name="idalib-close", daemon=True).start()
