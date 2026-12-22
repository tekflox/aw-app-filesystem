"""Definition validation. A definition never contains a secret *value*: only
the name of a vault secret. Anything that looks like an inline credential is
rejected rather than silently dropped."""
from __future__ import annotations

import re
from typing import Any

from .errors import FsError

PROTOCOLS = ("sftp", "ftp", "s3", "smb")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
SECRET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$|^\[[0-9A-Fa-f:.]+\]$")
USER_RE = re.compile(r"^[^\s\x00-\x1f\\/:@]{1,128}$|^[^\s\x00-\x1f/:]{1,128}$")
FORBIDDEN_KEYS = {"password", "passwd", "pass", "secret_value", "private_key", "key_pem",
                  "token", "secret_access_key", "access_key", "credential"}
RESERVED_NAMES = {"", ".", "..", "lost+found"}
DEFAULT_PORTS = {"sftp": 22, "ftp": 21, "s3": 443, "smb": 445}
HOSTKEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                 "ecdsa-sha2-nistp521", "ssh-rsa")
PEM_CA_RE = re.compile(r"^-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s-]+-----END CERTIFICATE-----\s*$")


def _bad(field: str, message: str) -> FsError:
    return FsError("invalid", message, field=field)


def _text(d: dict, key: str, *, required: bool = False, default: str = "", limit: int = 512) -> str:
    v = d.get(key, default)
    if v is None:
        v = default
    if not isinstance(v, str):
        raise _bad(key, f"{key} must be a string")
    v = v.strip()
    if required and not v:
        raise _bad(key, f"{key} is required")
    if len(v) > limit:
        raise _bad(key, f"{key} is too long")
    return v


def _remote_root(d: dict, protocol: str) -> str:
    v = _text(d, "remote_root", required=protocol in ("s3", "smb"))
    if any(p == ".." for p in v.replace("\\", "/").split("/")):
        raise _bad("remote_root", "remote_root may not contain '..'")
    if "\x00" in v:
        raise _bad("remote_root", "remote_root contains an invalid character")
    return v.strip("/") if protocol in ("s3", "smb") else (v or "/")


def validate(payload: Any, existing: dict | None = None) -> dict:
    """Return the normalized definition; raise :class:`FsError` otherwise.

    ``existing`` carries server-owned state (audience confirmation) that an
    edit must not be able to forge or accidentally keep after a change that
    widens what is shared.
    """
    if not isinstance(payload, dict):
        raise _bad("body", "expected a JSON object")
    leaked = FORBIDDEN_KEYS & {k.lower() for k in payload}
    if leaked:
        raise _bad(sorted(leaked)[0], "credentials are never stored here: put the value in the "
                   "workspace vault and enter only its secret name")
    name = _text(payload, "name", required=True, limit=64)
    if name in RESERVED_NAMES or not NAME_RE.match(name):
        raise _bad("name", "name must be 1-32 chars of a-z, 0-9, '-' or '_', starting with a letter or digit")
    protocol = _text(payload, "protocol", required=True).lower()
    if protocol not in PROTOCOLS:
        raise _bad("protocol", f"protocol must be one of {', '.join(PROTOCOLS)}")
    secret = _text(payload, "secret", required=True)
    if not SECRET_RE.match(secret):
        raise _bad("secret", "secret must be the name of a vault secret")
    out: dict[str, Any] = {"name": name, "protocol": protocol, "secret": secret,
                           "remote_root": _remote_root(payload, protocol)}
    host = _text(payload, "host", required=protocol != "s3" or not payload.get("endpoint"))
    if host and not HOST_RE.match(host):
        raise _bad("host", "host must be a DNS name or IP address, without scheme or path")
    port_raw = payload.get("port")
    try:
        port = int(port_raw) if port_raw not in (None, "") else DEFAULT_PORTS[protocol]
    except (TypeError, ValueError):
        raise _bad("port", "port must be a number") from None
    if not 1 <= port <= 65535:
        raise _bad("port", "port must be between 1 and 65535")
    out["host"], out["port"] = host, port
    user = _text(payload, "username", required=protocol != "s3")
    if user and not USER_RE.match(user):
        raise _bad("username", "username contains an invalid character")
    out["username"] = user
    ca = _text(payload, "ca_pem", limit=20000)
    if ca and not PEM_CA_RE.match(ca):
        raise _bad("ca_pem", "ca_pem must be one or more PEM certificates")
    out["ca_pem"] = ca
    out["cleartext_ack"] = False
    out["smb_identity_ack"] = False

    if protocol == "sftp":
        auth = _text(payload, "auth", default="password").lower()
        if auth not in ("password", "key"):
            raise _bad("auth", "auth must be 'password' or 'key'")
        out["auth"] = auth
        hk = payload.get("host_key")
        if hk:
            if not isinstance(hk, dict):
                raise _bad("host_key", "host_key must be an object")
            htype, b64, fp = (str(hk.get(k, "")).strip() for k in ("type", "key", "fingerprint"))
            if htype not in HOSTKEY_TYPES or not re.fullmatch(r"[A-Za-z0-9+/=]{16,8192}", b64) \
                    or not fp.startswith("SHA256:"):
                raise _bad("host_key", "host_key needs type, key and a SHA256 fingerprint")
            out["host_key"] = {"type": htype, "key": b64, "fingerprint": fp}
        else:
            out["host_key"] = None
    elif protocol == "ftp":
        tls = _text(payload, "tls", default="explicit").lower()
        if tls not in ("explicit", "implicit", "none"):
            raise _bad("tls", "tls must be explicit, implicit or none")
        out["tls"] = tls
        out["cleartext_ack"] = tls == "none" and bool(payload.get("cleartext_ack"))
        if tls == "none" and not out["cleartext_ack"]:
            raise FsError("cleartext_ack_required",
                          "Plain FTP sends the password and every file in cleartext.",
                          field="cleartext_ack")
    elif protocol == "s3":
        endpoint = _text(payload, "endpoint")
        if endpoint:
            m = re.fullmatch(r"(https?)://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:\d{1,5})?(/.*)?", endpoint)
            if not m:
                raise _bad("endpoint", "endpoint must be an http(s) URL such as https://s3.example.com")
            if m.group(1) == "http":
                out["cleartext_ack"] = bool(payload.get("cleartext_ack"))
                if not out["cleartext_ack"]:
                    raise FsError("cleartext_ack_required",
                                  "A plain http:// endpoint sends the keys and every file in cleartext.",
                                  field="cleartext_ack")
        out["endpoint"] = endpoint
        out["region"] = _text(payload, "region", limit=64)
        if not re.fullmatch(r"[A-Za-z0-9._-]*", out["region"]):
            raise _bad("region", "region contains an invalid character")
        if not endpoint:
            out["host"], out["port"] = "", 443
    elif protocol == "smb":
        out["domain"] = _text(payload, "domain", limit=128)
        if not payload.get("smb_identity_ack"):
            raise FsError("smb_identity_ack_required",
                          "Password SMB cannot verify the server's identity: the credential could "
                          "be sent to an impostor.", field="smb_identity_ack")
        out["smb_identity_ack"] = True

    # Server-owned: an edit keeps a confirmation only while nothing that widens
    # exposure changed; the safe default is to ask again.
    prior = (existing or {}).get("audience")
    keep = prior and all((existing or {}).get(k) == out.get(k)
                         for k in ("protocol", "host", "port", "remote_root", "endpoint"))
    out["audience"] = prior if keep else None
    return out
