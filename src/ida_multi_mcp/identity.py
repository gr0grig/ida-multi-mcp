"""Identity of the original input recorded in an IDA database.

These digests identify the loaded input, not edits to the IDB or the current
contents of a file that may have been replaced on disk.
"""


import hashlib
import os
from pathlib import Path
import stat


def compare_disk_input(path: str, algorithm: str, recorded: str, check_cancel) -> dict:
    """Compare a regular file at the loader path against the IDB's recorded digest."""
    result = {"path": path, "algorithm": algorithm}
    if not normalize_fingerprint({"algorithm": algorithm, "digest": recorded}):
        return dict(result, status="unavailable", reason="No valid loader digest")
    source = Path(path)
    if not source.is_absolute() or source.drive.startswith("\\\\"):
        return dict(result, status="unavailable", reason="Expected an absolute local file path")
    digest = hashlib.new(algorithm)
    try:
        # Nonblocking open also permits rejecting a POSIX FIFO without waiting for a writer.
        def open_input(name, flags):
            return os.open(name, flags | getattr(os, "O_NONBLOCK", 0))

        with open(source, "rb", opener=open_input) as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                return dict(result, status="unavailable", reason="Input is not a regular file")
            while True:
                check_cancel()
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            after = source.stat()
            if (not os.path.samestat(before, after) or before.st_size != after.st_size
                    or before.st_mtime_ns != after.st_mtime_ns):
                return dict(result, status="unavailable", reason="Input changed during hashing")
    except OSError as exc:
        return dict(result, status="unavailable", reason=str(exc))
    value = digest.hexdigest()
    return dict(result, status="match" if value == recorded.lower() else "mismatch", digest=value)


def normalize_fingerprint(value: object) -> dict[str, str] | None:
    if not isinstance(value, dict):
        return None
    algorithm = value.get("algorithm")
    lengths = {"sha256": 64, "md5": 32}
    if not isinstance(algorithm, str) or algorithm not in lengths:
        return None
    digest = value.get("digest")
    if not isinstance(digest, str):
        return None
    digest = digest.lower()
    if len(digest) != lengths[algorithm] or any(c not in "0123456789abcdef" for c in digest):
        return None
    return {"algorithm": algorithm, "digest": digest}


def read_input_digest(algorithm: str) -> str | None:
    """Return one validated digest recorded by the IDA loader."""
    try:
        import ida_nalt
        raw = getattr(ida_nalt, f"retrieve_input_file_{algorithm}")()
    except Exception:
        return None
    if not isinstance(raw, bytes):
        return None
    value = normalize_fingerprint({"algorithm": algorithm, "digest": raw.hex()})
    return value["digest"] if value else None


def read_input_fingerprint() -> dict[str, str] | None:
    """Read IDB-stored digests on the IDA thread, without reading the input file."""
    for algorithm in ("sha256", "md5"):
        digest = read_input_digest(algorithm)
        if digest:
            return {"algorithm": algorithm, "digest": digest}
    return None
