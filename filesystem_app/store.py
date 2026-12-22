"""Persistent named definitions: atomic, 0600, no secret values."""
from __future__ import annotations

import json
import os
import threading
from typing import Any

from .errors import FsError


class Store:
    def __init__(self, data_dir: str):
        self.dir = data_dir
        self.path = os.path.join(data_dir, "definitions.json")
        self._lock = threading.RLock()

    def _read(self) -> dict[str, dict]:
        try:
            with open(self.path, encoding="utf-8") as f:
                doc = json.load(f)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            # Fail closed and loud: never overwrite a store we could not read.
            raise FsError("invalid", f"definition store is unreadable: {type(exc).__name__}",
                          hint="Restore definitions.json from backup or remove it to start empty.") from exc
        defs = doc.get("definitions") if isinstance(doc, dict) else None
        return defs if isinstance(defs, dict) else {}

    def _write(self, defs: dict[str, dict]) -> None:
        os.makedirs(self.dir, exist_ok=True)
        tmp = f"{self.path}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "definitions": defs}, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def list(self) -> list[dict]:
        with self._lock:
            return [self._read()[k] for k in sorted(self._read())]

    def get(self, name: str) -> dict:
        with self._lock:
            d = self._read().get(name)
        if d is None:
            raise FsError("not_found", f"no folder named '{name}'")
        return d

    def create(self, d: dict) -> dict:
        with self._lock:
            defs = self._read()
            if d["name"] in defs:
                raise FsError("exists", f"a folder named '{d['name']}' already exists")
            defs[d["name"]] = d
            self._write(defs)
        return d

    def replace(self, name: str, d: dict) -> dict:
        with self._lock:
            defs = self._read()
            if name not in defs:
                raise FsError("not_found", f"no folder named '{name}'")
            if d["name"] != name:
                raise FsError("invalid", "a folder cannot be renamed; remove it and create another",
                              field="name")
            defs[name] = d
            self._write(defs)
        return d

    def update(self, name: str, **fields: Any) -> dict:
        with self._lock:
            defs = self._read()
            if name not in defs:
                raise FsError("not_found", f"no folder named '{name}'")
            defs[name] = {**defs[name], **fields}
            self._write(defs)
            return defs[name]

    def delete(self, name: str) -> None:
        with self._lock:
            defs = self._read()
            if name not in defs:
                raise FsError("not_found", f"no folder named '{name}'")
            del defs[name]
            self._write(defs)
