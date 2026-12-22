"""SSH host key discovery for pinning. Test fetches the key and shows the
fingerprint; saving pins it; mounts use only the pinned key."""
from __future__ import annotations

import subprocess
from typing import Callable

from .errors import FsError
from .models import HOST_RE, HOSTKEY_TYPES

PREFERRED = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
             "ecdsa-sha2-nistp521", "ssh-rsa")


def fetch(host: str, port: int, run: Callable = subprocess.run) -> dict:
    if not HOST_RE.match(host or ""):
        raise FsError("invalid", "host must be a DNS name or IP address", field="host")
    if not 1 <= int(port) <= 65535:
        raise FsError("invalid", "port must be between 1 and 65535", field="port")
    try:
        p = run(["ssh-keyscan", "-T", "10", "-p", str(int(port)), host],
                capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise FsError("timeout", "the server did not offer a host key in time") from None
    keys: dict[str, str] = {}
    for line in (p.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] in HOSTKEY_TYPES:
            keys.setdefault(parts[1], parts[2])
    if not keys:
        raise FsError("connection_refused", "no SSH host key was offered at that host and port",
                      hint="Check the host, the port and that an SSH/SFTP server is running there.")
    chosen = next(t for t in PREFERRED if t in keys)
    line = f"{chosen} {keys[chosen]}\n"
    fp = run(["ssh-keygen", "-lf", "-"], input=line, capture_output=True, text=True, timeout=10)
    fields = (fp.stdout or "").split()
    if fp.returncode != 0 or len(fields) < 2 or not fields[1].startswith("SHA256:"):
        raise FsError("remote_failed", "could not compute the host key fingerprint")
    return {"type": chosen, "key": keys[chosen], "fingerprint": fields[1],
            "also_offered": sorted(set(keys) - {chosen})}
