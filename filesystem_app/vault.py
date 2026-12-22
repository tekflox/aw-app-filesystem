"""Credential reads through the workspace secrets app.

The container holds a scoped ``awsk_`` key that can only POST
``/secrets/<name>/read`` and GET ``/requests/<id>`` (aw-workspace
``src/apps/remote_mounts.py``). Reads are approval-gated by the human; a
pending request id is persisted so a retry *resumes* it instead of sending a
second prompt (same pattern as aw-app-ssh's credentials.py). The value only
ever lives in memory for the duration of the call.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Callable

from .errors import FsError, scrub

POLL_INTERVAL_S = 2.0
APPROVAL_WAIT_S = 300


class Pending:
    """secret name -> outstanding request id (ids only, never values)."""

    def __init__(self, data_dir: str):
        self.path = os.path.join(data_dir, "pending.json")
        self._lock = threading.Lock()

    def _load(self) -> dict[str, str]:
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def get(self, name: str) -> str:
        with self._lock:
            return str(self._load().get(name, ""))

    def _save(self, d: dict) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = f"{self.path}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, self.path)

    def remember(self, name: str, request_id: str) -> None:
        with self._lock:
            d = self._load()
            d[name] = request_id
            self._save(d)

    def forget(self, name: str) -> None:
        with self._lock:
            d = self._load()
            if d.pop(name, None) is not None:
                self._save(d)


def _http(base: str, key: str):
    def call(method: str, path: str, body: dict | None = None, timeout: float = 20.0):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method,
                                     headers={"X-Api-Key": key, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed internal URL
                raw = r.read()
                status = r.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise FsError("vault_unavailable", f"cannot reach the secrets app ({type(e).__name__})") from e
        try:
            return status, json.loads(raw or b"{}")
        except ValueError:
            return status, {"detail": raw[:200].decode("utf-8", "replace")}
    return call


class Vault:
    def __init__(self, url: str, key: str, pending: Pending,
                 call: Callable | None = None, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        self.configured = bool(url and key)
        self._call = call or _http(url, key)
        self.pending = pending
        self._sleep, self._clock = sleep, clock

    def _fail(self, name: str, status: int, body) -> FsError:
        detail = scrub(str(body.get("detail", "")) if isinstance(body, dict) else str(body))
        low = detail.lower()
        if status in (401,) or (status == 403 and "scope" in low) or "not allowed" in low:
            return FsError("vault_forbidden", f"the vault refused this app's key ({status})")
        if "expired" in low:
            return FsError("approval_expired", f"the approval request for '{name}' expired unanswered")
        if status == 403 or "denied" in low:
            return FsError("approval_denied", f"'{name}' was denied")
        if status == 404 or "not found" in low or "no such" in low or "unknown secret" in low:
            return FsError("secret_missing", f"there is no vault secret named '{name}'")
        if status == 503:
            return FsError("vault_unavailable", "the workspace has no usable secret store")
        return FsError("vault_unavailable", f"the vault answered {status}: {detail}")

    def acquire(self, name: str, reason: str, on_pending: Callable[[str], None] | None = None,
                max_wait_s: float = APPROVAL_WAIT_S) -> str:
        """Return the secret value, waiting for the human if the gate is on."""
        if not self.configured:
            raise FsError("vault_forbidden", "this app has no vault key",
                          hint="The workspace issues the key at start; restart the app after the "
                               "fuse grant is applied.")
        # Keyed by name AND purpose: an approval the human gave for "test" must
        # never be consumed by a "mount" (which shares the folder).
        key = f"{name}\x00{reason}"
        request_id = self.pending.get(key)
        body: dict = {}
        if request_id:
            status, body = self._call("GET", f"/requests/{request_id}")
            if status == 404 or (status == 403 and "unknown or has expired" in str(body)):
                self.pending.forget(key)
                request_id = ""
            elif status >= 400:
                self.pending.forget(key)
                raise self._fail(name, status, body)
        if not request_id:
            status, body = self._call("POST", f"/secrets/{name}/read",
                                      {"reason": reason, "scope": "one_shot", "max_wait_s": 0,
                                       "agent": "aw-app-filesystem"})
            if status >= 400:
                raise self._fail(name, status, body)
            request_id = str(body.get("request_id") or "")
            if body.get("status") == "pending" and request_id:
                self.pending.remember(key, request_id)
        deadline = self._clock() + max_wait_s
        while True:
            st = body.get("status")
            if st == "approved" or (st is None and body.get("value") is not None):
                self.pending.forget(key)
                value = body.get("value")
                if not isinstance(value, str) or not value:
                    raise FsError("approval_expired",
                                  f"'{name}' was approved but its one-shot value was already delivered")
                return value
            if st in ("denied", "rejected"):
                self.pending.forget(key)
                raise FsError("approval_denied", f"'{name}' was denied")
            if st == "expired":
                self.pending.forget(key)
                raise FsError("approval_expired", f"the approval request for '{name}' expired unanswered")
            if st != "pending" or not request_id:
                raise FsError("vault_unavailable", f"unexpected vault answer for '{name}'")
            if on_pending:
                on_pending(request_id)
            if self._clock() >= deadline:
                # Still live and remembered: the next attempt resumes it.
                raise FsError("approval_pending", f"waiting for approval of '{name}'")
            self._sleep(POLL_INTERVAL_S)
            status, body = self._call("GET", f"/requests/{request_id}")
            if status >= 400:
                self.pending.forget(key)
                raise self._fail(name, status, body)
