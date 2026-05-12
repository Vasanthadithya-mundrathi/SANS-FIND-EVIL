from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import to_jsonable

ZERO_HASH = "0" * 64


def now_utc() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def stable_json(data: Any) -> str:
    return json.dumps(to_jsonable(data), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(data: str) -> str:
    return sha256_bytes(data.encode("utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.previous_hash = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return ZERO_HASH
        last = ZERO_HASH
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = json.loads(line)["entry_hash"]
        return last

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        with lock_path.open("a+", encoding="utf-8") as lock_handle:
            _lock(lock_handle)
            try:
                self.previous_hash = self._last_hash()
                body = {
                    "timestamp": now_utc(),
                    "event_type": event_type,
                    "payload": to_jsonable(payload),
                    "previous_hash": self.previous_hash,
                }
                entry_hash = sha256_text(stable_json(body))
                entry = {**body, "entry_hash": entry_hash}
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                self.previous_hash = entry_hash
                return entry
            finally:
                _unlock(lock_handle)


def verify_audit_log(path: Path) -> tuple[bool, list[str]]:
    if not path.exists():
        return False, [f"audit log not found: {path}"]
    previous = ZERO_HASH
    errors: list[str] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            entry = json.loads(line)
            actual_previous = entry.get("previous_hash")
            if actual_previous != previous:
                errors.append(f"line {line_no}: previous_hash mismatch")
            claimed_hash = entry.get("entry_hash")
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            expected_hash = sha256_text(stable_json(body))
            if claimed_hash != expected_hash:
                errors.append(f"line {line_no}: entry_hash mismatch")
            previous = claimed_hash
    return not errors, errors


def _lock(handle) -> None:
    try:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    except (ImportError, OSError):
        return


def _unlock(handle) -> None:
    try:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except (ImportError, OSError):
        return
