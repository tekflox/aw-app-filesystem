"""rclone configuration per definition.

The configuration is passed ONLY in the rclone process environment
(``RCLONE_CONFIG_R_*``); no config file is ever written and the child never
inherits this process's environment (which holds the vault key).
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from typing import Callable

from .errors import FsError

REMOTE = "R"
PREFIX = f"RCLONE_CONFIG_{REMOTE}_"
SFTP_KEY_ALGS = {"ssh-ed25519": "ssh-ed25519", "ssh-rsa": "rsa-sha2-512,rsa-sha2-256,ssh-rsa",
                 "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
                 "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384",
                 "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521"}

#: Flags every mount carries. --read-only is what makes the mount itself refuse
#: writes (EROFS) for every consumer; a consumer's `ro` bind does not.
MOUNT_FLAGS = ["--read-only", "--allow-other", "--vfs-cache-mode", "off",
               "--dir-cache-time", "10s", "--dir-perms", "0555", "--file-perms", "0444",
               "--contimeout", "15s", "--timeout", "30s", "--retries", "1",
               "--low-level-retries", "2", "--no-modtime"]


@dataclass
class Plan:
    env: dict[str, str]
    remote: str
    files: dict[str, str] = field(default_factory=dict)  # path -> content (non-secret)
    secrets: list[str] = field(default_factory=list)      # to scrub from any output


def obscure(value: str, rclone: str = "rclone", run: Callable = subprocess.run) -> str:
    p = run([rclone, "obscure", "-"], input=value, capture_output=True, text=True, timeout=15)
    if p.returncode != 0 or not p.stdout.strip():
        raise FsError("mount_failed", "rclone could not prepare the credential")
    return p.stdout.strip()


def known_hosts_line(d: dict) -> str:
    hk = d["host_key"]
    host = d["host"]
    target = host if d["port"] == 22 else f"[{host}]:{d['port']}"
    return f"{target} {hk['type']} {hk['key']}\n"


def _json_secret(value: str, *keys: str) -> dict:
    try:
        obj = json.loads(value)
        if not isinstance(obj, dict) or any(not obj.get(k) for k in keys):
            raise ValueError
        return obj
    except ValueError:
        raise FsError("secret_malformed",
                      "the S3 secret must be JSON with access_key_id and secret_access_key "
                      "(optional session_token)") from None


def build(d: dict, secret: str, workdir: str, rclone: str = "rclone",
          run: Callable = subprocess.run) -> Plan:
    """Environment + remote spec for ``d``. ``secret`` is the vault value."""
    env: dict[str, str] = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                           "HOME": workdir, "RCLONE_CONFIG": os.devnull,
                           "RCLONE_NO_UPDATE_MODTIME": "true"}
    files: dict[str, str] = {}
    secrets = [secret]
    p = d["protocol"]

    def put(key: str, value: str) -> None:
        env[PREFIX + key] = value

    if d.get("ca_pem"):
        ca = os.path.join(workdir, "ca.pem")
        files[ca] = d["ca_pem"] + "\n"
        env["SSL_CERT_FILE"] = ca

    if p == "sftp":
        if not d.get("host_key"):
            raise FsError("host_key_required", "this folder has no pinned SSH host key", field="host_key")
        kh = os.path.join(workdir, "known_hosts")
        files[kh] = known_hosts_line(d)
        put("TYPE", "sftp")
        put("HOST", d["host"])
        put("PORT", str(d["port"]))
        put("USER", d["username"])
        put("KNOWN_HOSTS_FILE", kh)
        put("HOST_KEY_ALGORITHMS", SFTP_KEY_ALGS[d["host_key"]["type"]])
        put("SKIP_LINKS", "true")
        put("KEY_USE_AGENT", "false")
        put("SET_MODTIME", "false")
        if d["auth"] == "key":
            pem = secret.strip()
            if "PRIVATE KEY" not in pem:
                raise FsError("secret_malformed", "the vault secret is not a PEM private key")
            put("KEY_PEM", pem.replace("\r\n", "\n").replace("\n", "\\n"))
        else:
            obs = obscure(secret, rclone, run)
            secrets.append(obs)
            put("PASS", obs)
        remote = f"{REMOTE}:{d['remote_root'] or '/'}"
    elif p == "ftp":
        put("TYPE", "ftp")
        put("HOST", d["host"])
        put("PORT", str(d["port"]))
        put("USER", d["username"])
        obs = obscure(secret, rclone, run)
        secrets.append(obs)
        put("PASS", obs)
        put("NO_CHECK_CERTIFICATE", "false")
        if d["tls"] == "explicit":
            put("EXPLICIT_TLS", "true")
        elif d["tls"] == "implicit":
            put("TLS", "true")
        elif not d.get("cleartext_ack"):
            raise FsError("cleartext_ack_required", "plain FTP needs the cleartext acknowledgement")
        remote = f"{REMOTE}:{d['remote_root'] or '/'}"
    elif p == "s3":
        obj = _json_secret(secret, "access_key_id", "secret_access_key")
        secrets += [str(obj["secret_access_key"]), str(obj.get("session_token") or "")]
        put("TYPE", "s3")
        put("PROVIDER", "Other" if d.get("endpoint") else "AWS")
        put("ENV_AUTH", "false")
        put("ACCESS_KEY_ID", str(obj["access_key_id"]))
        put("SECRET_ACCESS_KEY", str(obj["secret_access_key"]))
        if obj.get("session_token"):
            put("SESSION_TOKEN", str(obj["session_token"]))
        if d.get("endpoint"):
            put("ENDPOINT", d["endpoint"])
            put("FORCE_PATH_STYLE", "true")
        if d.get("region"):
            put("REGION", d["region"])
        remote = f"{REMOTE}:{d['remote_root']}"
    elif p == "smb":
        if not d.get("smb_identity_ack"):
            raise FsError("smb_identity_ack_required", "SMB identity acknowledgement is required")
        obs = obscure(secret, rclone, run)
        secrets.append(obs)
        put("TYPE", "smb")
        put("HOST", d["host"])
        put("PORT", str(d["port"]))
        put("USER", d["username"])
        put("PASS", obs)
        if d.get("domain"):
            put("DOMAIN", d["domain"])
        remote = f"{REMOTE}:{d['remote_root']}"
    else:  # pragma: no cover - validated earlier
        raise FsError("invalid", f"unknown protocol {p}")
    return Plan(env=env, remote=remote, files=files, secrets=[s for s in secrets if s])


def test_command(plan: Plan, rclone: str = "rclone") -> list[str]:
    """List the root (one level) with no mount. Same env, same credential."""
    return [rclone, "lsf", plan.remote, "--max-depth", "1",
            "--contimeout", "15s", "--timeout", "30s", "--retries", "1", "--low-level-retries", "1"]


def mount_command(plan: Plan, mountpoint: str, rclone: str = "rclone") -> list[str]:
    return [rclone, "mount", plan.remote, mountpoint, *MOUNT_FLAGS]
