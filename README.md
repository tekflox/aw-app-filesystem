# aw-app-filesystem

Read-only named remote folders for aw-workspace: **SFTP** (password or SSH key), **FTP/FTPS**, **S3 and S3-compatible**, **SMB 2/3**. One Tier-2 container app runs one `rclone` FUSE mount per definition (`--read-only --allow-other`) under the shared mount root that `aw-remote-host` prepares at boot. Subscribing apps (code-server) and every workspace-access agent read the mounts at `/workspace-remote/<name>` through an ordinary `ro,rslave` bind: no device, no capability, no credential.

Design: `design-aw-app-filesystem-v1` (card 43d5bf3b). This repo is stage 5 of 5; stages 1-4 (aw-remote-host, aw-workspace core #96, runners, code-server) are merged.

## Use it

Settings > Filesystem > **Add remote folder**. Per definition: Test (lists the root, no mount), Mount read-only, Unmount, Edit, Remove.

* **Credentials never go in the form.** Enter the *name* of a vault secret. Every Test and Mount asks the vault (approval-gated on Telegram unless that secret's gate is off). A pending approval is resumed, not re-asked. Removing a folder never touches the vault secret or remote data.
* **Secret formats**: SFTP password = the password; SFTP key = an unencrypted PEM private key; FTP/SMB = the password; S3 = JSON `{"access_key_id": "...", "secret_access_key": "...", "session_token": "..."}`.
* **SFTP** pins the server's host key: *Fetch host key* shows the fingerprint, saving pins it, mounts use only that key (a changed key refuses to mount). Server-side symlinks are skipped.
* **FTP** is explicit FTPS with certificate verification by default; implicit FTPS selectable; plain FTP only after a cleartext acknowledgement. An optional PEM CA can be set per folder.
* **S3**: endpoint blank = AWS; an `http://` endpoint needs the cleartext acknowledgement.
* **SMB** cannot verify the server's identity with password auth. The acknowledgement is required before a definition can be saved, so before any credential is sent, including Test.
* **Sharing disclosure.** Before a folder is mounted the panel lists every active subscribing app and "every agent with workspace access (including later ones)" and requires explicit confirmation; there is no per-consumer selection in v1. It is repeated when the subscriber set changes.

## Behaviour that matters

* Read-only is enforced by the mount itself (`EROFS` for write, rename, delete, mkdir in every consumer); a consumer's `ro` bind does not protect a propagated mount.
* Fail closed, no fallback: no `fuse` grant or no shared root means the panel shows **Unsupported** with the missing leg. Definitions can be edited and tested, never mounted, and nothing is mapped as a folder instead.
* Kill rclone: consumers get `ENOTCONN`, the state becomes `disconnected` and stays there until you unmount and mount again. The app never restarts rclone. (rclone retries transient network errors inside a live process.)
* App restart: definitions persist, every one comes back `disconnected`, leftover mounts under the root are lazily unmounted first.
* Mount is an async job with polled status (approvals can take five minutes and the Tier-2 proxy buffers whole responses).
* Out of scope for v1: writes, sync, auto-reconnect, RDP, MCP tools, per-consumer scoping.

## Errors

Every failure carries a stable `code`, a scrubbed message and a hint: `approval_denied`, `approval_expired`, `approval_pending`, `secret_missing`, `secret_malformed`, `auth_failed`, `permission_denied`, `remote_not_found`, `host_key_mismatch`, `host_key_required`, `tls_cert_invalid`, `connection_refused`, `dns`, `timeout`, `unsupported`, `audience_unconfirmed`, `cleartext_ack_required`, `smb_identity_ack_required`, `vault_unavailable`, `vault_forbidden`. Secret values, obscured passwords, PEM keys and `user:pass@` URLs are scrubbed from everything returned or logged.

## Deployment order (operator)

1. aw-workspace core with #96 must be **running** before this app (and code-server >= v0.31.0) is installed or updated: the new volume placeholders are unknown to an older core and the container fails to start.
2. Install this app. Without the host grant it installs and shows Unsupported.
3. Last, outside any agent run, in a safe window: grant `fuse` to the signed app (`aw-remote-host bootstrap-workspace --host-power=fuse`). This recreates the workspace container. Nothing in this repo applies it.

## Development

```bash
pip install -r requirements-dev.txt pytest jsonschema -r container/requirements.txt httpx
pytest tests/ -q --cov=filesystem_app          # unit tests, CI gate (fail_under in pyproject.toml)
python3 tests/validate_manifest.py aw-app.json
```

Real-service run (SFTP, FTP, FTPS, S3, SMB on a private network): `tests/integration/README.md`. rclone is pinned and checksum-verified in `container/Dockerfile`; an upgrade needs a per-protocol regression pass with that run.

See `docs/aw-app-filesystem.md` for the design notes, measured behaviour and known gaps.
