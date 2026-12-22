import json
import os
import subprocess

import pytest
from fastapi.testclient import TestClient

from filesystem_app import models, mounter
from filesystem_app.api import audience_digest, build_app
from filesystem_app.errors import FsError
from filesystem_app.mounter import Manager, parse_mountinfo
from filesystem_app.store import Store
from filesystem_app.vault import Pending, Vault

HK = {"type": "ssh-ed25519", "key": "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "fingerprint": "SHA256:abc"}


class World:
    """Fake kernel + rclone: a mount table, a fake process, a fake fusermount."""

    def __init__(self, tmp, shared=True, fuse=True, mount_ok=True, list_ok=True, proc_out="", vault_value="pw"):
        self.root = str(tmp / "root")
        os.makedirs(self.root)
        self.fuse = str(tmp / "fuse")
        if fuse:
            open(self.fuse, "w").close()
        self.table = [{"mountpoint": self.root, "optional": ["shared:7"] if shared else [], "fstype": "ext4"}]
        self.mount_ok, self.list_ok, self.proc_out, self.procs, self.lsf_rc, self.lsf_err = mount_ok, list_ok, proc_out, [], 0, ""
        self.run_calls = []
        data = str(tmp / "data")
        self.store = Store(data)
        self.vault_value = vault_value
        self.vault = Vault("u", "k", Pending(data), call=self.vault_call)
        self.mgr = Manager(self.store, self.vault, self.root, str(tmp / "work"), "rclone",
                           mountinfo=lambda: [dict(m) for m in self.table], popen=self.popen,
                           run=self.run, fuse_dev=self.fuse)

    def vault_call(self, method, path, body=None):
        return 200, {"status": "approved", "request_id": "r", "value": self.vault_value}

    def popen(self, cmd, **kw):
        mp = cmd[3]
        if self.mount_ok:
            self.table.append({"mountpoint": mp, "optional": [], "fstype": "fuse.rclone"})
        w = self

        class P:
            returncode = None
            stdout = iter(w.proc_out.splitlines())

            def poll(s):
                return s.returncode if (not w.mount_ok or s.returncode is not None) else None

            def terminate(s):
                s.returncode = -15

            def wait(s, t=None):
                s.returncode = -15

            def kill(s):
                s.returncode = -9
        if not self.mount_ok:
            P.returncode = 1
        p = P()
        self.procs.append(p)
        return p

    def run(self, cmd, **kw):
        self.run_calls.append(cmd)
        if cmd[0] == "fusermount3":
            self.table = [m for m in self.table if m["mountpoint"] != cmd[-1]]
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[1] == "obscure":
            return subprocess.CompletedProcess(cmd, 0, "OBS", "")
        return subprocess.CompletedProcess(cmd, self.lsf_rc, "a/\nb.txt\n", self.lsf_err)

    def define(self, **kw):
        d = models.validate({"name": "docs", "protocol": "sftp", "host": "h.example", "username": "u",
                             "secret": "s", "remote_root": "/srv", "host_key": HK, **kw})
        d["audience"] = {"digest": "x"}
        self.store.create(d)
        return d


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def test_parse_mountinfo_handles_escapes_and_junk():
    t = ("36 35 0:30 / /remote\\040mounts rw shared:7 - tmpfs tmpfs rw\n"
         "40 36 0:44 / /a rw - fuse.rclone R: rw\nnot a mount line\n1 2 3 4\n")
    got = parse_mountinfo(t)
    assert got[0]["mountpoint"] == "/remote mounts" and got[0]["optional"] == ["shared:7"]
    assert got[1]["fstype"] == "fuse.rclone" and len(got) == 2
    assert mounter.read_mountinfo()


def test_support_checks_each_leg(tmp_path):
    assert World(tmp_path / "a").mgr.support()["supported"]
    assert "no /dev/fuse" in World(tmp_path / "b", fuse=False).mgr.support()["reason"]
    assert "not a shared mount" in World(tmp_path / "c", shared=False).mgr.support()["reason"]
    s = World(tmp_path / "s")  # bind-over-itself: covered private entry, visible shared one on top
    s.table = [{"mountpoint": s.root, "optional": [], "fstype": "tmpfs"},
               {"mountpoint": s.root, "optional": ["shared:9"], "fstype": "tmpfs"}]
    assert s.mgr.support()["supported"]
    s.table.reverse()
    assert not s.mgr.support()["supported"]
    x = World(tmp_path / "d")
    x.table = []
    assert "not a mount point" in x.mgr.support()["reason"]
    x.mgr.root = str(tmp_path / "missing")
    assert "not mounted into this container" in x.mgr.support()["reason"]

    def boom():
        raise OSError

    y = World(tmp_path / "e")
    y.mgr._mountinfo = boom
    assert "not a mount point" in y.mgr.support()["reason"]
    assert y.mgr._entry("x") is None


def test_mount_success_unmount_flow(w):
    w.define()
    job = w.mgr.mount("docs", sync=True)
    assert job["status"] == "done", job
    assert w.mgr.state("docs")["state"] == "mounted" and w.mgr.state("docs")["entry_present"]
    cmd = [c for c in w.procs][0]
    assert os.path.isdir(os.path.join(w.root, "docs"))
    j = w.mgr.unmount("docs")
    assert j["status"] == "done" and w.mgr.state("docs")["state"] == "disconnected"
    assert not w.mgr.state("docs")["entry_present"] and w.procs[0].returncode == -15 and cmd


def test_mount_refused_when_unsupported_or_gates_missing(tmp_path):
    x = World(tmp_path / "a", shared=False)
    x.define()
    with pytest.raises(FsError) as e:
        x.mgr.mount("docs")
    assert e.value.code == "unsupported"
    y = World(tmp_path / "b")
    d = y.define()
    y.store.update("docs", audience=None)
    with pytest.raises(FsError) as e:
        y.mgr.mount("docs")
    assert e.value.code == "audience_unconfirmed"
    y.store.update("docs", audience={"digest": "x"}, host_key=None)
    with pytest.raises(FsError) as e:
        y.mgr.mount("docs")
    assert e.value.code == "host_key_required"
    for patch, code in (({"protocol": "smb", "smb_identity_ack": False}, "smb_identity_ack_required"),
                        ({"protocol": "ftp", "tls": "none", "cleartext_ack": False}, "cleartext_ack_required"),
                        ({"protocol": "s3", "endpoint": "http://m", "cleartext_ack": False}, "cleartext_ack_required")):
        y.store.update("docs", **{k: v for k, v in {**d, **patch}.items() if k != "name"})
        with pytest.raises(FsError) as e:
            y.mgr._gate(y.store.get("docs"), mounting=False)
        assert e.value.code == code


def test_mount_failure_is_classified_scrubbed_and_cleaned(tmp_path):
    x = World(tmp_path, mount_ok=False, proc_out="Failed: ssh: handshake failed: knownhosts: key mismatch pw")
    x.define()
    job = x.mgr.mount("docs", sync=True)
    assert job["status"] == "failed" and job["error"]["code"] == "host_key_mismatch"
    assert "pw" not in json.dumps(job)
    assert x.mgr.state("docs")["state"] == "disconnected" and x.mgr.state("docs")["error"]["code"] == "host_key_mismatch"


def test_mount_that_cannot_list_is_torn_down(w, monkeypatch):
    w.define()
    monkeypatch.setattr(Manager, "_probe", staticmethod(lambda mp: "listing the mount failed: permission denied"))
    job = w.mgr.mount("docs", sync=True)
    assert job["status"] == "failed" and job["error"]["code"] == "permission_denied"
    assert not any(m["fstype"] == "fuse.rclone" for m in w.table)


def test_dead_rclone_reports_disconnected_and_stays(w):
    w.define()
    w.mgr.mount("docs", sync=True)
    w.procs[0].returncode = 1
    s = w.mgr.state("docs")
    assert s["state"] == "disconnected" and s["error"]["code"] == "connection_lost" and s["entry_present"]
    assert w.mgr.state("docs")["state"] == "disconnected"  # sticky, not restarted
    assert len(w.procs) == 1
    again = w.mgr.mount("docs", sync=True)  # explicit remount clears the stale entry first
    assert again["status"] == "done" and len(w.procs) == 2


def test_vault_errors_surface_as_job_errors(tmp_path):
    x = World(tmp_path)
    x.define()
    x.vault._call = lambda *a, **k: (403, {"detail": "'s' was denied by the human."})
    job = x.mgr.mount("docs", sync=True)
    assert job["error"]["code"] == "approval_denied" and not x.procs if hasattr(x, "procs") else True
    x.vault._call = lambda *a, **k: (200, {"status": "pending", "request_id": "r"})
    x.vault.acquire = lambda *a, **k: (_ for _ in ()).throw(FsError("approval_pending", "waiting"))
    job = x.mgr.mount("docs", sync=True)
    assert job["status"] == "pending" and x.mgr.state("docs")["awaiting_approval"]


def test_test_connection_ok_failure_timeout_and_no_state_change(w):
    w.define()
    ok = w.mgr.test("docs", sync=True)
    assert ok["status"] == "done" and ok["result"]["entries"] == ["a/", "b.txt"]
    assert w.mgr.state("docs")["state"] == "disconnected"
    w.lsf_rc, w.lsf_err = 1, "ssh: unable to authenticate"
    assert w.mgr.test("docs", sync=True)["error"]["code"] == "auth_failed"
    orig = w.run

    def slow(cmd, **kw):
        if cmd[1] == "lsf":
            raise subprocess.TimeoutExpired(cmd, 1)
        return orig(cmd, **kw)
    w.mgr._run = slow
    assert w.mgr.test("docs", sync=True)["error"]["code"] == "timeout"
    assert not os.path.exists(os.path.join(w.mgr.workdir, "docs"))  # workdir pruned


def test_busy_and_internal_errors_and_job_lookup(w, monkeypatch):
    w.define()
    w.mgr._busy.add("docs")
    with pytest.raises(FsError) as e:
        w.mgr.test("docs")
    assert e.value.code == "busy"
    assert w.mgr.state("docs")["state"] == "connecting"
    w.mgr._busy.clear()
    monkeypatch.setattr(mounter.Manager, "_plan", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("secret pw")))
    job = w.mgr.test("docs", sync=True)
    assert job["status"] == "failed" and "pw" not in json.dumps(job)
    assert w.mgr.job(job["id"])["status"] == "failed"
    with pytest.raises(FsError):
        w.mgr.job("nope")
    for _ in range(60):
        w.mgr.test("docs", sync=True)
    assert len(w.mgr._jobs) <= 51


def test_async_job_runs_in_thread(w):
    w.define()
    j = w.mgr.test("docs", sync=False)
    for _ in range(100):
        if w.mgr.job(j["id"])["status"] != "running":
            break
        import time
        time.sleep(0.02)
    assert w.mgr.job(j["id"])["status"] == "done"


def test_remove_unmounts_but_only_deletes_definition(w):
    w.define()
    w.mgr.mount("docs", sync=True)
    w.mgr.remove("docs")
    assert w.store.list() == [] and not any(m["fstype"] == "fuse.rclone" for m in w.table)
    assert not any(c[0] == "rclone" and c[1] not in ("obscure", "lsf") for c in w.run_calls)
    with pytest.raises(FsError):
        w.mgr.remove("docs")


def test_unmount_failure_is_reported(w):
    w.define()
    w.mgr.mount("docs", sync=True)
    w.mgr._run = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "busy")
    with pytest.raises(FsError):
        w.mgr.remove("docs")
    j = w.mgr.unmount("docs")
    assert j["status"] == "failed"


def test_cleanup_stale_unmounts_everything_under_root(w):
    os.makedirs(os.path.join(w.root, "old"))
    w.table.append({"mountpoint": os.path.join(w.root, "old"), "optional": [], "fstype": "fuse.rclone"})
    assert w.mgr.cleanup_stale() == [os.path.join(w.root, "old")]
    assert not any(m["mountpoint"].endswith("/old") for m in w.table) and not os.path.exists(os.path.join(w.root, "old"))
    w.mgr.root = str(w.mgr.root) + "-gone"
    assert w.mgr.cleanup_stale() == []


# ---- HTTP surface -----------------------------------------------------------

TOKEN = "t0k3n-" + "x" * 40
OPERATOR = {"x-aw-proxy-token": TOKEN, "x-aw-identity-kind": "user", "x-aw-identity-sub": "op-1"}


def authed(app):
    """A client that behaves like core's proxy for a signed-in operator."""
    return TestClient(app, headers=OPERATOR)

@pytest.fixture
def client(w):
    return authed(build_app(w.mgr, proxy_token=TOKEN)), w


BODY = {"name": "docs", "protocol": "sftp", "host": "h.example", "username": "u", "secret": "s",
        "remote_root": "/srv", "host_key": HK}


def test_http_crud_state_and_error_shape(client):
    c, w = client
    assert c.get("/healthz").json() == {"ok": True}
    assert "Filesystem" in c.get("/").text and "use strict" in c.get("/app.js").text
    assert c.post("/api/definitions", json={**BODY, "password": "x"}).json()["code"] == "invalid"
    r = c.post("/api/definitions", json=BODY)
    assert r.status_code == 200 and r.json()["state"] == "disconnected"
    assert c.post("/api/definitions", json=BODY).status_code == 409
    st = c.get("/api/state").json()
    assert st["supported"] and st["definitions"][0]["mount_path"] == "/workspace-remote/docs"
    assert c.put("/api/definitions/docs", json={**BODY, "port": 2222}).json()["port"] == 2222
    assert c.put("/api/definitions/none", json=BODY).status_code == 404
    assert c.delete("/api/definitions/docs").json() == {"ok": True}
    assert c.get("/api/jobs/zzz").status_code == 404


def test_http_mount_requires_confirmation_and_blocks_edit_while_mounted(client):
    c, w = client
    c.post("/api/definitions", json=BODY)
    r = c.post("/api/definitions/docs/mount", json={})
    assert r.status_code == 409 and r.json()["code"] == "audience_unconfirmed"
    aud = {"apps": ["code-server"], "agents": True}
    r = c.post("/api/definitions/docs/mount", json={"confirm_audience": True, "audience": aud})
    assert r.status_code == 200
    jid = r.json()["id"]
    for _ in range(100):
        j = c.get(f"/api/jobs/{jid}").json()
        if j["status"] != "running":
            break
        import time
        time.sleep(0.05)
    assert j["status"] == "done", j
    assert c.put("/api/definitions/docs", json=BODY).json()["code"] == "busy"
    # audience changed since confirmation: must be re-confirmed
    r = c.post("/api/definitions/docs/mount", json={"audience": {"apps": ["code-server", "kb"]}})
    assert r.json()["code"] == "audience_unconfirmed"
    assert c.post("/api/definitions/docs/mount", json={}).json()["code"] == "audience_unconfirmed"  # review 1
    assert audience_digest({"apps": ["b", "a"]}) == audience_digest({"apps": ["a", "b"]}) and audience_digest(None) == audience_digest({})
    assert c.post("/api/definitions/docs/unmount").json()["status"] == "done"
    bad = c.post("/api/definitions/docs/mount", json={"confirm_audience": True, "audience": "x"})
    assert bad.status_code == 400


def test_http_test_and_hostkey(client, monkeypatch):
    c, w = client
    c.post("/api/definitions", json=BODY)
    jid = c.post("/api/definitions/docs/test").json()["id"]
    for _ in range(100):
        j = c.get(f"/api/jobs/{jid}").json()
        if j["status"] != "running":
            break
        import time
        time.sleep(0.05)
    assert j["status"] == "done"
    from filesystem_app import hostkey
    monkeypatch.setattr(hostkey, "fetch", lambda h, p: {"type": "ssh-ed25519", "key": "K", "fingerprint": "SHA256:x"})
    assert c.post("/api/sftp/hostkey", json={"host": "h"}).json()["fingerprint"] == "SHA256:x"


def test_unsupported_state_is_reported(tmp_path):
    w = World(tmp_path, fuse=False)
    c = authed(build_app(w.mgr, proxy_token=TOKEN))
    st = c.get("/api/state").json()
    assert not st["supported"] and "fuse" in st["reason"]
    c.post("/api/definitions", json=BODY)
    r = c.post("/api/definitions/docs/mount", json={"confirm_audience": True, "audience": {"apps": []}})
    assert r.json()["code"] == "unsupported"


def test_default_manager_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FS_DATA_DIR", str(tmp_path / "d"))
    monkeypatch.setenv("FS_MOUNT_ROOT", str(tmp_path / "nowhere"))
    monkeypatch.setenv("FS_WORKDIR", str(tmp_path / "w"))
    monkeypatch.setenv("AW_APP_PROXY_TOKEN", TOKEN)
    c = authed(build_app())
    assert c.get("/api/state").json()["supported"] is False


def test_mount_without_audience_in_body_is_refused_even_if_previously_confirmed(client):
    c, w = client
    c.post("/api/definitions", json=BODY)
    aud = {"apps": ["code-server"], "agents": True}
    assert c.post("/api/definitions/docs/mount", json={"confirm_audience": True, "audience": aud}).status_code == 200
    import time
    time.sleep(0.5)
    c.post("/api/definitions/docs/unmount")
    r = c.post("/api/definitions/docs/mount", json={})
    assert r.status_code == 409 and r.json()["code"] == "audience_unconfirmed"


def test_unexpected_error_during_mount_kills_rclone_and_resets_state(w, monkeypatch):
    w.define()
    orig = Manager._probe

    def boom(mp):
        raise RuntimeError("secret pw")
    monkeypatch.setattr(Manager, "_probe", staticmethod(boom))
    job = w.mgr.mount("docs", sync=True)
    assert job["status"] == "failed" and "pw" not in json.dumps(job)
    s = w.mgr.state("docs")
    assert s["state"] == "disconnected" and s["error"]["code"] == "mount_failed"
    assert w.procs and w.procs[0].returncode == -15 and not s["entry_present"]
    monkeypatch.setattr(Manager, "_probe", staticmethod(orig))


def test_unexpected_error_during_mount_does_not_stick_in_connecting(w):
    w.define()

    def boom(*a, **k):
        raise PermissionError("rclone not executable pw")
    w.mgr._popen = boom
    job = w.mgr.mount("docs", sync=True)
    assert job["status"] == "failed" and job["error"]["code"] == "mount_failed" and "pw" not in json.dumps(job)
    s = w.mgr.state("docs")
    assert s["state"] == "disconnected" and s["error"]["code"] == "mount_failed"


def test_hostkey_endpoint_bad_port_is_a_validation_error(client):
    c, _ = client
    r = c.post("/api/sftp/hostkey", json={"host": "h", "port": "abc"})
    assert r.status_code == 400 and r.json()["field"] == "port"
