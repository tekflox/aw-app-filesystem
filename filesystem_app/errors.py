"""Actionable, scrubbed errors.

Every failure the operator can see is an :class:`FsError` with a stable
``code`` (what the UI switches on), a plain message and a ``hint`` (what to do
next). Nothing that reaches the UI, a log line or the definition store may
contain a credential: :func:`scrub` removes known secret values and anything
that looks like ``user:password@host``.
"""
from __future__ import annotations

import re

#: code -> (HTTP status, default hint)
CODES: dict[str, tuple[int, str]] = {
    "unsupported": (409, "The host has not provided the shared mount root or the fuse grant."),
    "invalid": (400, "Fix the highlighted field and try again."),
    "exists": (409, "Pick another name or edit the existing definition."),
    "not_found": (404, ""),
    "busy": (409, "Another operation on this folder is still running."),
    "vault_unavailable": (503, "The workspace vault is unreachable. Check the secrets app and retry."),
    "vault_forbidden": (502, "The vault refused this app's key. Restart the app so the workspace re-issues it."),
    "secret_missing": (400, "Create the secret in Settings > Secrets, then retry."),
    "secret_malformed": (400, "The secret does not have the format this protocol needs."),
    "approval_pending": (202, "Approve the request on Telegram; the same request is resumed, not re-asked."),
    "approval_denied": (403, "The request was denied. Retry and approve it, or allow this secret in its policy."),
    "approval_expired": (403, "Nobody answered in time. Retry to send a fresh request."),
    "audience_unconfirmed": (409, "Confirm the sharing disclosure before mounting."),
    "cleartext_ack_required": (409, "Acknowledge the cleartext warning to use this connection."),
    "smb_identity_ack_required": (409, "Acknowledge that SMB server identity cannot be verified."),
    "host_key_required": (409, "Fetch and confirm the server's SSH host key first."),
    "host_key_mismatch": (502, "The server's host key changed. Verify it, then re-pin it deliberately."),
    "tls_cert_invalid": (502, "The server certificate is not trusted. Fix the certificate or add its CA."),
    "auth_failed": (502, "The server rejected the credential. Check the user and the vault secret."),
    "permission_denied": (502, "The credential has no rights on the remote root."),
    "remote_not_found": (502, "The remote path, bucket or share does not exist."),
    "connection_refused": (502, "Nothing is listening at that host and port."),
    "dns": (502, "The host name did not resolve."),
    "timeout": (502, "The server did not answer in time."),
    "mount_failed": (502, "rclone could not mount the folder."),
    "remote_failed": (502, "The remote server returned an error."),
}


class FsError(Exception):
    def __init__(self, code: str, message: str, hint: str | None = None, field: str | None = None):
        super().__init__(message)
        if code not in CODES:  # pragma: no cover - programming error
            raise ValueError(f"unknown error code {code}")
        self.code = code
        self.message = message
        self.hint = CODES[code][1] if hint is None else hint
        self.field = field

    @property
    def status(self) -> int:
        return CODES[self.code][0]

    def as_dict(self) -> dict:
        out = {"code": self.code, "message": self.message, "hint": self.hint}
        if self.field:
            out["field"] = self.field
        return out


_URL_CRED = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]*@")
_KV_CRED = re.compile(r"(?i)\b(pass(?:word)?|secret(?:_access_key)?|key_pem|token|access_key_id)\s*[=:]\s*\S+")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)


def scrub(text: str, secrets: list[str] | tuple[str, ...] = (), limit: int = 400) -> str:
    """Remove credentials from ``text`` and bound its length."""
    out = text or ""
    for s in secrets:
        if s:
            out = out.replace(s, "***")
    out = _PEM.sub("***", out)
    out = _URL_CRED.sub(r"\1***@", out)
    out = _KV_CRED.sub(lambda m: f"{m.group(1)}=***", out)
    out = " ".join(out.split())
    return out[:limit]


#: (regex on the lowercased rclone output, code, message)
_PATTERNS: list[tuple[str, str, str]] = [
    (r"key mismatch|knownhosts|host key|hostkey", "host_key_mismatch",
     "The server's SSH host key does not match the pinned key."),
    (r"x509|certificate|tls: failed to verify|unknown authority", "tls_cert_invalid",
     "The server certificate could not be verified."),
    (r"unable to authenticate|permission denied \(publickey|authentication failed|"
     r"login incorrect|530 |invalidaccesskeyid|signaturedoesnotmatch|"
     r"status_logon_failure|logon failure|invalid credentials|access denied.*password|"
     r"ssh: handshake failed|logon is invalid|bad username or authentication", "auth_failed", "The server rejected the credential."),
    (r"nosuchbucket|no such bucket|bucket .*not found|status_bad_network_name|"
     r"bad network name|directory not found|no such file|not found|couldn.t find root|"
     r"nosuchkey", "remote_not_found", "The remote path, bucket or share was not found."),
    (r"access denied|accessdenied|forbidden|permission denied|status_access_denied|"
     r"550 ", "permission_denied", "The credential has no rights on the remote root."),
    (r"connection refused", "connection_refused", "The server refused the connection."),
    (r"no such host|lookup .* on|name or service not known|dial tcp: lookup", "dns",
     "The host name did not resolve."),
    (r"i/o timeout|timed out|deadline exceeded|context deadline|timeout", "timeout",
     "The server did not answer in time."),
]


def classify(output: str, secrets: list[str] | tuple[str, ...] = (), *, mounting: bool = False) -> FsError:
    """Map rclone's stderr onto an actionable error. The raw text is scrubbed
    and kept (bounded) as detail; the code and message are ours."""
    low = (output or "").lower()
    detail = scrub(output, secrets)
    for pattern, code, message in _PATTERNS:
        if re.search(pattern, low):
            return FsError(code, f"{message} ({detail})" if detail else message)
    return FsError("mount_failed" if mounting else "remote_failed",
                   detail or "rclone exited without an error message")
