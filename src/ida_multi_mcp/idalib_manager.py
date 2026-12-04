"""idalib subprocess lifecycle manager.

Spawns, monitors, and terminates headless idalib worker processes.
Each worker opens one binary and listens on a unique localhost port.
Does NOT depend on ``idapro`` — purely manages subprocesses.
"""

from __future__ import annotations

import atexit
import os
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from uuid import uuid4
from typing import TYPE_CHECKING

from .health import is_process_alive, ping_instance, query_binary_metadata, query_binary_identity

if TYPE_CHECKING:
    from .registry import InstanceRegistry

# Default timeout (seconds) waiting for worker to become ready.
_READY_TIMEOUT = 120
# Poll interval while waiting for worker readiness.
_READY_POLL_INTERVAL = 0.5

# idalib library file name per platform.
_IDALIB_NAMES = {
    "win32": "idalib.dll",
    "darwin": "libidalib.dylib",
    "linux": "libidalib.so",
}


def is_idalib_available() -> bool:
    """Check whether the detected IDA installation includes idalib (Pro only).

    Returns True if idalib.dll / libidalib.* exists in the IDA directory
    resolved from IDADIR or ida-config.json.
    """
    ida_dir = _resolve_ida_dir()
    if not ida_dir:
        return False
    lib_name = _IDALIB_NAMES.get(sys.platform, "libidalib.so")
    return os.path.isfile(os.path.join(ida_dir, lib_name))


def _resolve_ida_dir() -> str | None:
    """Resolve IDA dir from IDADIR env or ida-config.json (no filesystem scan)."""
    env_dir = os.environ.get("IDADIR", "").strip()
    if env_dir and os.path.isdir(env_dir):
        return env_dir
    # ida-config.json
    if sys.platform == "win32":
        cfg_path = os.path.join(os.environ.get("APPDATA", ""), "Hex-Rays", "IDA Pro", "ida-config.json")
    else:
        cfg_path = os.path.join(os.path.expanduser("~"), ".idapro", "ida-config.json")
    try:
        import json
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        d = cfg.get("Paths", {}).get("ida-install-dir", "").strip()
        if d and os.path.isdir(d):
            return d
    except Exception:
        pass
    return None


def _find_free_port(host: str = "127.0.0.1") -> int:
    """Bind an ephemeral port, release it, return the number.

    There is a small TOCTOU race, but acceptable for localhost-only use.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


class IdalibManager:
    """Manages headless idalib worker subprocesses.

    Each call to :meth:`spawn_session` starts a new Python subprocess
    that opens one binary via ``idapro``, starts an HTTP MCP server on
    a unique port, and registers itself in the shared
    :class:`InstanceRegistry` so the router can forward tool calls.
    """

    def __init__(
        self,
        registry: InstanceRegistry,
        python_executable: str | None = None,
    ):
        self.registry = registry
        self._close_namespace = uuid4().hex if sys.platform == "win32" else None
        self.python_executable = python_executable or sys.executable
        # instance_id -> subprocess.Popen
        self._processes: dict[str, subprocess.Popen] = {}
        # Register cleanup on interpreter shutdown
        atexit.register(self.close_all_sessions)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def spawn_session(
        self,
        input_path: str,
        *,
        host: str = "127.0.0.1",
        timeout: int = _READY_TIMEOUT,
        unsafe: bool = False,
    ) -> dict:
        """Spawn a headless idalib worker for *input_path*.

        Returns a dict with ``instance_id``, ``host``, ``port``, ``pid``,
        ``binary`` on success, or ``error`` on failure.
        """
        if not is_idalib_available():
            return {
                "error": (
                    "idalib is not available. Headless mode requires IDA Pro "
                    "(IDA Home/Free do not include idalib). "
                    "Ensure IDADIR points to an IDA Pro installation."
                )
            }

        resolved_path = os.path.realpath(input_path)
        if not os.path.isfile(resolved_path):
            return {"error": f"File not found: {input_path}"}

        port = _find_free_port(host)

        cmd = [
            self.python_executable,
            "-m", "ida_multi_mcp.idalib_worker",
            "--host", host,
            "--port", str(port),
        ]
        if unsafe:
            cmd.append("--unsafe")
        cmd.append(resolved_path)

        worker_env = None
        creation_flags = 0
        if sys.platform == "win32":
            from .idalib_win_close import ENV_NAME
            worker_env = {**os.environ, ENV_NAME: self._close_namespace}
            # Keep CTRL_BREAK as a fallback for older worker interpreters.
            creation_flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP

        try:
            # stdin MUST be DEVNULL: when the MCP server runs as a stdio child
            # of an MCP client (Claude, Trae, Cursor, etc.), its stdin is the
            # MCP protocol pipe. Without stdin=DEVNULL the worker inherits
            # this pipe, and idalib.dll's initialization blocks reading from
            # it — the worker never reaches serve(), causing the persistent
            # "did not become ready" timeout.
            # stdout=DEVNULL discards IDA's analysis output.
            # stderr=PIPE is drained by a background thread (see below) to
            # prevent pipe buffer deadlock.
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                creationflags=creation_flags,
                env=worker_env,
            )
        except FileNotFoundError:
            return {
                "error": (
                    f"Python executable not found: {self.python_executable}. "
                    "Set --idalib-python to the correct Python with idapro installed."
                )
            }
        except Exception as exc:
            return {"error": f"Failed to spawn idalib worker: {exc}"}

        # Drain stderr in background to prevent pipe buffer deadlock.
        # Without this, IDA's analysis logs fill the OS pipe and the worker
        # blocks forever on stderr.write(), never starting its HTTP server.
        # Bounded deque so a chatty worker cannot grow memory without limit.
        stderr_chunks: deque[bytes] = deque(maxlen=64)

        def _drain_stderr():
            try:
                for chunk in iter(lambda: proc.stderr.read(4096), b""):
                    stderr_chunks.append(chunk)
            except Exception:
                pass

        stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
        try:
            stderr_thread.start()
            if not self._wait_for_ready(host, port, proc, timeout):
                raise TimeoutError(f"idalib worker did not become ready within {timeout}s")

            # Ask the worker for its canonical module name so the registry matches
            # what the metadata resource reports. Falls back to basename when the
            # input was an IDB (e.g. foo.exe.i64 → module is "foo.exe") or query fails.
            metadata = query_binary_metadata(host, port, timeout=5.0)
            module_name = (metadata or {}).get("module") if metadata else None
            binary_name = module_name or os.path.basename(resolved_path)
            identity = query_binary_identity(host, port)
            instance_id = self.registry.register(
                pid=proc.pid,
                port=port,
                idb_path=resolved_path,
                host=host,
                binary_name=binary_name,
                binary_path=resolved_path,
                input_fingerprint=(identity or {}).get("input_fingerprint"),
                type="idalib",
            )
        except BaseException as exc:
            self._terminate_gracefully(proc, self._close_namespace)
            if stderr_thread.ident is not None:
                stderr_thread.join(timeout=1)
            if not isinstance(exc, Exception):
                raise
            stderr_text = b"".join(list(stderr_chunks)).decode(errors="replace")[-500:]
            return {"error": f"Could not start idalib session: {exc}. Last stderr: {stderr_text}"}

        self._processes[instance_id] = proc
        return {
            "instance_id": instance_id,
            "host": host,
            "port": port,
            "pid": proc.pid,
            "binary": binary_name,
        }

    def close_session(self, instance_id: str) -> dict:
        """Terminate the worker for *instance_id* and unregister it.

        Returns ``{"ok": True}`` on success or ``{"error": ...}`` on failure.
        """
        proc = self._processes.get(instance_id)
        if proc is None:
            # The registry is shared; another manager may own this live process.
            return {"error": f"Instance '{instance_id}' is not a managed idalib session"}

        # Terminate the subprocess, preferring a graceful shutdown so the
        # worker can close its IDB cleanly.
        try:
            self._terminate_gracefully(proc, self._close_namespace)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"error": f"Could not confirm idalib worker exit: {exc}"}

        self._processes.pop(instance_id, None)
        self.registry.unregister(instance_id)
        return {"ok": True}

    @staticmethod
    def _terminate_gracefully(proc: subprocess.Popen, namespace: str | None = None) -> None:
        """Ask the worker to shut down cleanly, then force-kill if it lingers.

        On Windows, ``proc.terminate()`` maps to TerminateProcess, which the
        worker cannot intercept to close its IDB. Signal its local event or
        use CTRL_BREAK_EVENT if this worker has no event.
        On POSIX, SIGTERM already triggers the worker's clean-shutdown handler.
        """
        if proc.poll() is not None:
            return

        # Step 1: graceful request (CTRL_BREAK on Windows, SIGTERM on POSIX).
        try:
            if sys.platform == "win32":
                from .idalib_win_close import request_close
                if not namespace or not request_close(namespace, proc.pid):
                    import signal as _signal
                    proc.send_signal(_signal.CTRL_BREAK_EVENT)
            else:
                proc.terminate()
            proc.wait(timeout=10)
            return
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass

        # Step 2 (Windows only): TerminateProcess, since CTRL_BREAK may be
        # ignored. On POSIX the graceful step already sent SIGTERM, so go
        # straight to the hard kill below instead of repeating terminate().
        if sys.platform == "win32":
            try:
                proc.terminate()
                proc.wait(timeout=5)
                return
            except subprocess.TimeoutExpired:
                pass
            except Exception:
                pass

        # Step 3: hard kill.
        proc.kill()
        proc.wait(timeout=5)

    def close_all_sessions(self) -> int:
        """Terminate all managed idalib workers. Returns count closed."""
        ids = list(self._processes.keys())
        for iid in ids:
            self.close_session(iid)
        return len(ids)

    def list_sessions(self) -> list[dict]:
        """Return info about all managed idalib sessions."""
        result = []
        for iid, proc in list(self._processes.items()):
            info = self.registry.get_instance(iid)
            alive = is_process_alive(proc.pid)
            if not alive:
                # Clean up dead workers.
                del self._processes[iid]
                self.registry.unregister(iid)
                continue
            result.append({
                "instance_id": iid,
                "pid": proc.pid,
                "host": info.get("host", "127.0.0.1") if info else "127.0.0.1",
                "port": info.get("port", 0) if info else 0,
                "binary_name": info.get("binary_name", "unknown") if info else "unknown",
                "binary_path": info.get("binary_path", "") if info else "",
                "type": "idalib",
            })
        return result

    def get_status(self, instance_id: str) -> dict:
        """Health / readiness check for a specific idalib session."""
        proc = self._processes.get(instance_id)
        if proc is None:
            return {"error": f"Instance '{instance_id}' is not a managed idalib session"}

        info = self.registry.get_instance(instance_id)
        alive = is_process_alive(proc.pid)
        if not alive:
            del self._processes[instance_id]
            self.registry.unregister(instance_id)
            return {
                "instance_id": instance_id,
                "alive": False,
                "reachable": False,
                "error": "Worker process is dead",
            }

        host = info.get("host", "127.0.0.1") if info else "127.0.0.1"
        port = info.get("port", 0) if info else 0
        reachable = ping_instance(host, port, timeout=5.0)

        return {
            "instance_id": instance_id,
            "pid": proc.pid,
            "alive": True,
            "reachable": reachable,
            "binary_name": info.get("binary_name", "unknown") if info else "unknown",
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _wait_for_ready(
        self,
        host: str,
        port: int,
        proc: subprocess.Popen,
        timeout: int,
    ) -> bool:
        """Return readiness before the deadline, raising if the worker exits."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            exit_code = proc.poll()
            if exit_code is not None:
                raise RuntimeError(f"idalib worker exited with code {exit_code} during startup")
            if ping_instance(host, port, timeout=2.0):
                return True
            time.sleep(_READY_POLL_INTERVAL)
        return False
