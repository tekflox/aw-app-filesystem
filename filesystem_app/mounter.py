"""Mount lifecycle. One rclone process per definition, never auto-restarted.

States per definition: ``disconnected`` (default and after any restart or a
dead rclone), ``connecting`` (vault approval / mounting), ``mounted``,
``unmounting``. A failure leaves the definition ``disconnected`` with the last
error attached; nothing retries by itself. "No automatic reconnect" means this
app never restarts a dead rclone; rclone still retries transient network
errors inside a live process.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import hashlib
import json
import threading
import time
import uuid
from collections import deque
from urllib.parse import urlsplit
from typing import Callable

from . import engine
from .errors import FsError, classify, scrub
from .store import Store
from .vault import Vault

MOUNT_TIMEOUT_S = 30.0
TEST_TIMEOUT_S = 60.0
_OCT = re.compile(r"\\([0-7]{3})")


def _unescape(s: str) -> str:
    return _OCT.sub(lambda m: chr(int(m.group(1), 8)), s)


def destination(d: dict) -> str:
    """``protocol://host:port/path`` for the approver. Built from validated
    fields only; any userinfo/query in an endpoint is dropped and the result
    is scrubbed, so it can never carry a credential."""
    proto, path = d["protocol"], str(d.get("remote_root") or "").strip("/")
    host, port = d.get("host") or "", d.get("port")
    if proto == "s3" and d.get("endpoint"):
        u = urlsplit(d["endpoint"])
        host = u.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        port = u.port or (443 if u.scheme == "https" else 80)
        base = u.path.strip("/")
        path = "/".join(p for p in (base, path) if p)
        proto = f"s3+{u.scheme}"
    elif proto == "s3":
        host = "s3.amazonaws.com"  # validate() stores host="" when there is no custom endpoint
    return scrub(f"{proto}://{host}:{port}/{path}", limit=300)


def destination_digest(d: dict) -> str:
    """Stable fingerprint of everything that decides *where* this definition
    connects. A change makes the vault request text (and the pending-request
    key derived from it) different, so the human is asked again."""
    keys = ("protocol", "host", "port", "remote_root", "endpoint", "username", "secret", "auth", "tls",
            "cleartext_ack", "smb_identity_ack", "domain", "region", "ca_pem", "host_key")
    parts = {k: d.get(k) for k in keys}
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:10]


def approval_text(op: str, d: dict, actor: str) -> str:
    """What the vault approver reads: operation, acting subject, destination.
    Never a credential."""
    who = scrub(re.sub(r"[\x00-\x1f\x7f]", "", actor or ""), limit=64) or "unknown"
    verb = {"test": "Test connection to", "mount": "Mount (read-only)"}[op]
    return (f"{verb} {destination(d)} for remote folder '{d['name']}' "
            f"requested by {who} [dest {destination_digest(d)}]")


def parse_mountinfo(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        f, r = left.split(), right.split()
        if len(f) < 6 or len(r) < 2:
            continue
        out.append({"mountpoint": _unescape(f[4]), "optional": f[6:], "fstype": r[0]})
    return out


def read_mountinfo() -> list[dict]:
    with open("/proc/self/mountinfo", encoding="utf-8") as f:
        return parse_mountinfo(f.read())


class Manager:
    def __init__(self, store: Store, vault: Vault, root: str, workdir: str, rclone: str = "rclone",
                 mountinfo: Callable[[], list[dict]] = read_mountinfo,
                 popen: Callable = subprocess.Popen, run: Callable = subprocess.run,
                 fuse_dev: str = "/dev/fuse"):
        self.store, self.vault, self.root, self.workdir = store, vault, root, workdir
        self.rclone, self._mountinfo, self._popen, self._run = rclone, mountinfo, popen, run
        self.fuse_dev = fuse_dev
        self._lock = threading.RLock()
        self._busy: set[str] = set()
        self._procs: dict[str, subprocess.Popen] = {}
        self._logs: dict[str, deque] = {}
        self._secrets: dict[str, list[str]] = {}
        self._last: dict[str, dict] = {}   # name -> {state, error, since, step}
        self._jobs: dict[str, dict] = {}

    # ---- support ---------------------------------------------------------
    def support(self) -> dict:
        """Why mounting is impossible, or ok. Checked before EVERY mount: a
        mount made while the root is not shared succeeds locally and nobody
        else would see it."""
        reason = ""
        if not os.path.exists(self.fuse_dev):
            reason = ("no /dev/fuse in this container: the host has not granted `fuse` "
                      "(aw-remote-host bootstrap-workspace --host-power=fuse, applied by the operator)")
        elif not os.path.isdir(self.root):
            reason = f"the shared mount root {self.root} is not mounted into this container"
        else:
            try:
                entry = self._top(self.root)
            except OSError:
                entry = None
            if entry is None:
                reason = f"{self.root} is not a mount point: the host did not provide a shared root"
            elif not any(o.startswith("shared:") for o in entry["optional"]):
                reason = (f"{self.root} is not a shared mount (no 'shared:' in mountinfo): mounts "
                          "made here would be invisible to other apps and agents")
        return {"supported": not reason, "reason": reason}

    def mountpoint(self, name: str) -> str:
        return os.path.join(self.root, name)

    def _entry(self, name: str) -> dict | None:
        try:
            return self._top(self.mountpoint(name))
        except OSError:
            return None

    def _top(self, path: str) -> dict | None:
        """The visible mount at ``path``: mountinfo lists a bind-over-itself
        (and any remount) as several entries at one path, the LAST is on top."""
        hits = [m for m in self._mountinfo() if m["mountpoint"] == path]
        return hits[-1] if hits else None

    # ---- state -----------------------------------------------------------
    def state(self, name: str) -> dict:
        with self._lock:
            last = dict(self._last.get(name, {}))
            proc = self._procs.get(name)
            if proc is not None and proc.poll() is not None and last.get("state") == "mounted":
                # rclone died: the entry lingers (consumers get ENOTCONN, which
                # is fail-closed) until an explicit unmount. We do not restart it.
                tail = scrub(" ".join(self._logs.get(name, [])), self._secrets.get(name, []))
                last = {"state": "disconnected", "since": time.time(),
                        "error": {"code": "connection_lost",
                                  "message": f"rclone exited ({proc.returncode}); the mount is dead "
                                             f"and reads fail until you unmount it. {tail}".strip(),
                                  "hint": "Unmount to clear it, then mount again."}}
                self._last[name] = last
            if not last:
                last = {"state": "disconnected"}
            if name in self._busy and last.get("state") == "disconnected":
                last["state"] = "connecting"
            last["entry_present"] = self._entry(name) is not None
            return last

    def _set(self, name: str, **kw) -> None:
        with self._lock:
            self._last[name] = {**kw, "since": time.time()}

    # ---- jobs --------------------------------------------------------------
    def job(self, job_id: str) -> dict:
        with self._lock:
            j = self._jobs.get(job_id)
        if j is None:
            raise FsError("not_found", "unknown job")
        return dict(j)

    def _start(self, kind: str, name: str, fn: Callable[[dict], None], sync: bool) -> dict:
        with self._lock:
            if name in self._busy:
                raise FsError("busy", f"'{name}' already has an operation in progress")
            self._busy.add(name)
            jid = uuid.uuid4().hex[:12]
            job = {"id": jid, "kind": kind, "name": name, "status": "running", "step": "starting",
                   "error": None, "result": None, "started": time.time()}
            self._jobs[jid] = job
            for old in sorted(self._jobs.values(), key=lambda j: j["started"])[:-50]:
                self._jobs.pop(old["id"], None)

        def run() -> None:
            try:
                fn(job)
                job["status"] = "done"
            except FsError as e:
                job["status"] = "pending" if e.code == "approval_pending" else "failed"
                job["error"] = e.as_dict()
            except Exception as e:  # noqa: BLE001 - never leak raw exception text
                job["status"] = "failed"
                job["error"] = FsError("mount_failed", f"internal error ({type(e).__name__})").as_dict()
            finally:
                with self._lock:
                    self._busy.discard(name)
                job["finished"] = time.time()

        if sync:
            run()
        else:
            threading.Thread(target=run, name=f"fs-{kind}-{name}", daemon=True).start()
        return dict(job)

    # ---- plan --------------------------------------------------------------
    def _gate(self, d: dict, *, mounting: bool) -> None:
        if d["protocol"] == "smb" and not d.get("smb_identity_ack"):
            raise FsError("smb_identity_ack_required", "SMB identity acknowledgement is required")
        if d["protocol"] == "ftp" and d["tls"] == "none" and not d.get("cleartext_ack"):
            raise FsError("cleartext_ack_required", "plain FTP needs the cleartext acknowledgement")
        if d["protocol"] == "s3" and (d.get("endpoint") or "").startswith("http://") \
                and not d.get("cleartext_ack"):
            raise FsError("cleartext_ack_required", "a plain http endpoint needs the cleartext acknowledgement")
        if d["protocol"] == "sftp" and not d.get("host_key"):
            raise FsError("host_key_required", "this folder has no pinned SSH host key", field="host_key")
        if mounting and not d.get("audience"):
            raise FsError("audience_unconfirmed", "the sharing disclosure has not been confirmed")

    def _plan(self, d: dict, job: dict, reason: str, mounting: bool = False):
        job["step"] = "waiting for vault approval"
        if mounting:
            self._set(d["name"], state="connecting", step=job["step"])
        value = self.vault.acquire(d["secret"], reason, on_pending=lambda rid: job.update(request_id=rid))
        job["step"] = "preparing"
        wd = os.path.join(self.workdir, d["name"])
        os.makedirs(wd, mode=0o700, exist_ok=True)
        plan = engine.build(d, value, wd, self.rclone, self._run)
        for path, content in plan.files.items():
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
        return plan

    # ---- test --------------------------------------------------------------
    def test(self, name: str, sync: bool = False, actor: str = "") -> dict:
        d = self.store.get(name)

        def fn(job: dict) -> None:
            self._gate(d, mounting=False)
            try:
                plan = self._plan(d, job, approval_text("test", d, actor))
                job["step"] = "listing the remote root"
                try:
                    p = self._run(engine.test_command(plan, self.rclone), env=plan.env,
                                  capture_output=True, text=True, timeout=TEST_TIMEOUT_S)
                except subprocess.TimeoutExpired:
                    raise FsError("timeout", "the listing did not finish in time") from None
                if p.returncode != 0:
                    raise classify(p.stderr or p.stdout, plan.secrets)
                entries = [e for e in (p.stdout or "").splitlines() if e][:50]
                job["result"] = {"entries": entries, "count": len(entries)}
            finally:
                self._prune_workdir(name)

        return self._start("test", name, fn, sync)

    # ---- mount -------------------------------------------------------------
    def mount(self, name: str, sync: bool = False, actor: str = "") -> dict:
        d = self.store.get(name)
        sup = self.support()
        if not sup["supported"]:
            raise FsError("unsupported", sup["reason"])
        self._gate(d, mounting=True)

        def fn(job: dict) -> None:
            mp = self.mountpoint(name)
            try:
                if self._entry(name) is not None:
                    self._unmount_entry(name)  # explicit remount clears a dead/stale entry
                plan = self._plan(d, job, approval_text("mount", d, actor), mounting=True)
                job["step"] = "mounting"
                self._set(name, state="connecting", step="mounting")
                sup2 = self.support()  # the root can disappear between request and mount
                if not sup2["supported"]:
                    raise FsError("unsupported", sup2["reason"])
                os.makedirs(mp, exist_ok=True)
                os.chmod(mp, 0o555)
                log: deque = deque(maxlen=40)
                proc = self._popen(engine.mount_command(plan, mp, self.rclone), env=plan.env,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, start_new_session=True)
                with self._lock:
                    self._procs[name], self._logs[name], self._secrets[name] = proc, log, plan.secrets
                threading.Thread(target=self._drain, args=(proc, log), daemon=True).start()
                deadline = time.monotonic() + MOUNT_TIMEOUT_S
                while time.monotonic() < deadline:
                    entry = self._entry(name)
                    if entry is not None and entry["fstype"].startswith("fuse"):
                        # rclone mounts before it has proven it can list; prove it.
                        probe = self._probe(mp)
                        if probe is None:
                            self._set(name, state="mounted", step="")
                            job["result"] = {"mountpoint": f"/workspace-remote/{name}"}
                            return
                        self._kill(name)
                        self._unmount_entry(name)
                        raise classify(probe + " " + " ".join(log), plan.secrets, mounting=True)
                    if proc.poll() is not None:
                        break
                    time.sleep(0.2)
                time.sleep(0.2)
                err = classify(" ".join(log), plan.secrets, mounting=True)
                self._kill(name)
                self._unmount_entry(name)
                raise err
            except FsError as e:
                if e.code != "approval_pending":
                    self._set(name, state="disconnected", error=e.as_dict())
                else:
                    self._set(name, state="disconnected", error=e.as_dict(), awaiting_approval=True)
                raise
            except Exception as e:  # noqa: BLE001 - never leave 'connecting' or an orphan rclone
                self._kill(name)
                try:
                    self._unmount_entry(name)
                except Exception:  # noqa: BLE001 - best effort; boot cleanup is the backstop
                    pass
                err = FsError("mount_failed", f"internal error while mounting ({type(e).__name__})")
                self._set(name, state="disconnected", error=err.as_dict())
                raise err from None
            except Exception as e:  # noqa: BLE001 - never leave rclone or 'connecting' behind
                self._kill(name)
                try:
                    self._unmount_entry(name)
                except Exception:  # noqa: BLE001
                    pass
                err = FsError("mount_failed", f"internal error ({type(e).__name__})")
                self._set(name, state="disconnected", error=err.as_dict())
                raise err from e
            finally:
                self._prune_workdir(name)

        return self._start("mount", name, fn, sync)

    @staticmethod
    def _drain(proc, log: deque) -> None:
        try:
            for line in proc.stdout:
                log.append(line.strip())
        except (ValueError, OSError):  # pragma: no cover - pipe closed
            pass

    @staticmethod
    def _probe(mp: str) -> str | None:
        try:
            os.listdir(mp)
            return None
        except OSError as e:
            return f"listing the mount failed: {e.strerror or e}"

    def _prune_workdir(self, name: str) -> None:
        shutil.rmtree(os.path.join(self.workdir, name), ignore_errors=True)

    # ---- unmount ------------------------------------------------------------
    def _kill(self, name: str) -> None:
        with self._lock:
            proc = self._procs.pop(name, None)
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(5)
            except Exception:  # noqa: BLE001
                proc.kill()

    def _unmount_entry(self, name: str) -> None:
        mp = self.mountpoint(name)
        for _ in range(3):
            if self._entry(name) is None:
                break
            self._run(["fusermount3", "-u", "-z", mp], capture_output=True, text=True, timeout=20)
            time.sleep(0.2)
        if self._entry(name) is not None:
            raise FsError("mount_failed", f"could not unmount {mp}",
                          hint="Restart the app: it lazily unmounts everything under the root at start.")
        try:
            os.rmdir(mp)
        except OSError:
            pass

    def unmount(self, name: str, sync: bool = True) -> dict:
        self.store.get(name)

        def fn(job: dict) -> None:
            job["step"] = "unmounting"
            self._set(name, state="unmounting")
            # Unmount first, then kill rclone: killing aborts the FUSE connection, so a
            # consumer holding a stale handle gets ENOTCONN rather than a live read.
            self._unmount_entry(name)
            self._kill(name)
            self._set(name, state="disconnected")

        return self._start("unmount", name, fn, sync)

    def remove(self, name: str) -> None:
        """Unmount if needed, then delete the definition only (never the vault
        secret or any remote data)."""
        self.store.get(name)
        if self._entry(name) is not None or name in self._procs:
            job = self.unmount(name, sync=True)
            if job["status"] != "done":
                raise FsError((job["error"] or {}).get("code", "mount_failed"),
                              (job["error"] or {}).get("message", "could not unmount"))
        self.store.delete(name)
        with self._lock:
            for m in (self._last, self._logs, self._secrets):
                m.pop(name, None)

    # ---- boot ----------------------------------------------------------------
    def cleanup_stale(self) -> list[str]:
        """Lazily unmount anything left under the root by a previous run and
        remove the empty directories, so the next mount cannot stack on a dead
        one. Every definition then reports ``disconnected``."""
        cleaned: list[str] = []
        try:
            entries = [m for m in self._mountinfo()
                       if m["mountpoint"].startswith(self.root.rstrip("/") + "/")]
        except OSError:
            entries = []
        for m in entries:
            self._run(["fusermount3", "-u", "-z", m["mountpoint"]], capture_output=True, text=True, timeout=20)
            cleaned.append(m["mountpoint"])
        try:
            for child in os.listdir(self.root):
                p = os.path.join(self.root, child)
                try:
                    os.rmdir(p)
                except OSError:
                    pass
        except OSError:
            pass
        return cleaned
