# aw-app-filesystem

Read-only named remote folders (SFTP, FTP/FTPS, S3-compatible, SMB2/3) mounted with rclone FUSE under a shared root. Settings > Filesystem manages definitions; credentials stay in the workspace vault.

## Architecture

* Container app (`tier: container`), runs as root so `--allow-other` and the FUSE mount work. Needs host power `fuse` (optional: the app installs without it and shows Unsupported).
* Volumes: `$AW_APP_DATA` -> `/data` (definitions, pending approval ids; never secret values), `$AW_REMOTE_MOUNTS_ROOT` -> `/mnt/remote-mounts` (rw, rshared; expands to nothing on an unsupported host). The target is under `/mnt` on purpose: in the nested podman engine used for testing, FUSE mounts failed with `EACCES` at top-level paths such as `/remote-mounts` and worked under `/mnt/...`.
* Vault: core injects `AW_VAULT_URL` + `AW_VAULT_KEY`, an `awsk_` key limited to `POST /secrets/*` and `GET /requests/*` of the secrets app. Value held in memory only; rclone gets it through its own process environment (never the vault key, never a config file or argv).
* Support is re-checked before every mount: `/dev/fuse` exists, the root is a mount point, and the topmost mountinfo entry for it carries `shared:`. Otherwise Unsupported (a mount made on a non-shared root would be invisible to others).

## Measured on this change (isolated services, not the live host)

SFTP (password, key), FTP, FTPS, S3 (moto), SMB (Samba) on a private podman network, rclone v1.76.1: read of a known file, `EROFS` for create/append/rename/delete/mkdir, killed rclone -> `ENOTCONN` + `disconnected` that stays, explicit unmount, removal, app-process kill with a live mount -> definitions persist and no stale entries, distinct sanitized errors, no secret in rclone env/argv/disk. Evidence: `tests/integration/`.

## Known gaps (verify at activation)

* Live signed-in Settings, the master API key through core (403), and an unauthenticated edge call (401) are not verified; nothing was installed.

* Propagation to real consumers (agent, code-server) needs the host's shared root and the `fuse` grant: not testable without the operator's activation.
* The audience list is fetched by the panel from `GET /api/apps/-/remote-folders/audience` on the workspace origin; if the panel is served from a different origin and that call fails, mounting is blocked (fail closed) with an explanation.
* Control API authorization (core contract aw-workspace #97): every route except `GET /healthz` requires `X-AW-Proxy-Token` equal to `AW_APP_PROXY_TOKEN` (constant-time compare) AND `X-AW-Identity-Kind: user` with a subject, all stamped by core's reverse proxy after IdentityGuard. Anything else (no/wrong token, api_key, scoped, guest, none, duplicated headers, unset env token) gets a generic 401 before routing or body parsing, so there is no side effect. Agents, API keys and sibling containers dialling the app directly cannot manage mounts; a vault approval never substitutes for this. Mutating calls log `audit actor=<sub> <method> <path>`. Requires a core that contains #97 (without it the app denies everything).
* Vault approval text: every Test/Mount read request carries the operation (`Test connection to` / `Mount (read-only)`), the acting signed-in subject, the destination as `protocol://host:port/path` (s3 custom endpoints as `s3+https://host:port/path`) and a destination digest, never a credential (control characters stripped, URL userinfo and key=value credentials scrubbed). The pending-approval key is derived from that text, so editing protocol, host, port, path, endpoint, username or secret name makes the next Test/Mount a fresh vault request instead of resuming the old one. One-shot scope is unchanged.
* Residual (not closed by this app): agents with full workspace access run as the workspace uid and can read the 0700 secrets dir, including this proxy token and the vault key, from disk. They are denied at every network door, but the file-level boundary is a platform decision (assessed separately by the Architect).
* Real Telegram approval flow, real Postgres vault minting and boot behaviour were not exercised (a stand-in vault with the same routes was used).
* FTP has no rclone `skip_links`: a server-side symlink is visible in a listing; the FTP server decides whether it resolves outside its root.
* moto does not validate S3 signatures, so S3 `auth_failed` is covered by classification unit tests only.
