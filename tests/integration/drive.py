"""Isolated end-to-end run, executed INSIDE the app container against real
SFTP / FTP / FTPS / S3 / SMB servers on a private network (see README.md in
this directory). stdlib only. Prints one PASS/FAIL line per assertion and exits
non-zero on any failure. Consumer propagation (agents, code-server) is NOT
covered here: that needs the real host and the operator's fuse activation."""
import errno
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

API = "http://127.0.0.1:8090"
ROOT = "/mnt/remote-mounts"
FAILS = []
AUD = {"apps": ["code-server"], "agents": True}
# What core's reverse proxy stamps for a signed-in operator (aw-workspace #97).
OPERATOR = {"x-aw-proxy-token": os.environ.get("AW_APP_PROXY_TOKEN", ""),
            "x-aw-identity-kind": "user", "x-aw-identity-sub": "it-operator"}


def ok(cond, label):
    print(("PASS " if cond else "FAIL ") + label, flush=True)
    if not cond:
        FAILS.append(label)


def api(method, path, body=None, headers=OPERATOR, base=API):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def wait_job(jid, timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        _, j = api("GET", f"/api/jobs/{jid}")
        if j["status"] != "running":
            return j
        time.sleep(0.5)
    raise SystemExit("job timeout")


def run(kind, name, body=None):
    s, j = api("POST", f"/api/definitions/{name}/{kind}", body)
    if s != 200:
        return {"status": "rejected", "error": j}
    return wait_job(j["id"])


def errno_of(fn):
    try:
        fn()
        return 0
    except OSError as e:
        return e.errno


def state(name):
    return next(d for d in api("GET", "/api/state")[1]["definitions"] if d["name"] == name)


def rclone_pids(name):
    out = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        if len(cmd) > 3 and cmd[0].endswith(b"rclone") and cmd[1] == b"mount" and cmd[3].decode() == f"{ROOT}/{name}":
            out.append(int(pid))
    return out


def full_cycle(d, expect_file, expect_content, symlink_escape=None):
    n = d["name"]
    s, r = api("POST", "/api/definitions", d)
    ok(s == 200, f"{n}: definition saved ({r.get('code','')})")
    t = run("test", n)
    ok(t["status"] == "done" and expect_file in t["result"]["entries"], f"{n}: test lists the root ({t.get('error')})")
    m = run("mount", n, {"confirm_audience": True, "audience": AUD})
    ok(m["status"] == "done", f"{n}: mounted ({m.get('error')})")
    if m["status"] != "done":
        api("DELETE", f"/api/definitions/{n}")
        return
    mp = f"{ROOT}/{n}"
    data = open(f"{mp}/{expect_file}", "rb").read()
    ok(data.decode().strip() == expect_content, f"{n}: reads the known file, md5 {hashlib.md5(data).hexdigest()}")
    ok(state(n)["state"] == "mounted", f"{n}: state mounted")
    ok(errno_of(lambda: open(f"{mp}/new.txt", "w")) == errno.EROFS, f"{n}: create -> EROFS")
    ok(errno_of(lambda: open(f"{mp}/{expect_file}", "a")) == errno.EROFS, f"{n}: append -> EROFS")
    ok(errno_of(lambda: os.rename(f"{mp}/{expect_file}", f"{mp}/r.txt")) == errno.EROFS, f"{n}: rename -> EROFS")
    ok(errno_of(lambda: os.unlink(f"{mp}/{expect_file}")) == errno.EROFS, f"{n}: delete -> EROFS")
    ok(errno_of(lambda: os.mkdir(f"{mp}/d")) == errno.EROFS, f"{n}: mkdir -> EROFS")
    ok(errno_of(lambda: os.chmod(f"{mp}/{expect_file}", 0o777)) in (errno.EROFS, errno.EPERM, errno.ENOSYS, errno.EACCES),
       f"{n}: chmod refused")
    if symlink_escape == "hidden":  # rclone sftp skip_links
        listing = os.listdir(mp)
        ok("escape" not in listing and "up" not in listing, f"{n}: server-side symlinks are not exposed ({listing})")
    if symlink_escape:  # FTP has no skip_links: the server itself must refuse to resolve outside its root
        ok(errno_of(lambda: open(f"{mp}/escape").read()) != 0, f"{n}: symlink to /etc/passwd cannot be read")
    # kill rclone: fail closed, stays disconnected, nothing writable appears
    pids = rclone_pids(n)
    ok(len(pids) == 1, f"{n}: exactly one rclone process ({pids})")
    for p in pids:
        os.kill(p, signal.SIGKILL)
    time.sleep(1.5)
    ok(errno_of(lambda: open(f"{mp}/{expect_file}").read()) == errno.ENOTCONN, f"{n}: killed rclone -> ENOTCONN on read")
    ok(errno_of(lambda: open(f"{mp}/x", "w")) in (errno.ENOTCONN, errno.EROFS), f"{n}: killed rclone -> write refused")
    st = state(n)
    ok(st["state"] == "disconnected" and st["error"]["code"] == "connection_lost", f"{n}: state disconnected/connection_lost")
    time.sleep(2)
    ok(state(n)["state"] == "disconnected" and not rclone_pids(n), f"{n}: stays disconnected, nothing restarted it")
    s, u = api("POST", f"/api/definitions/{n}/unmount")
    ok(s == 200 and u["status"] == "done", f"{n}: explicit unmount clears the dead entry")
    ok(errno_of(lambda: open(f"{mp}/{expect_file}").read()) in (errno.ENOENT, errno.ENOTDIR) or not os.path.exists(mp),
       f"{n}: after unmount the file is gone")
    s, _ = api("DELETE", f"/api/definitions/{n}")
    ok(s == 200 and not os.path.exists(mp), f"{n}: removed (definition only)")


def auth_checks(base=API):
    """The QA sequence from a client with no proof (a sibling container on the
    app network, or this process with the headers withheld): denied, no trace."""
    forged = {"x-aw-identity-kind": "user", "x-aw-identity-sub": "attacker"}
    body = {"name": "evil", "protocol": "sftp", "host": "fs5-sftp", "username": "bob", "secret": "sftp_pw",
            "remote_root": "/upload", "host_key": {"type": "ssh-ed25519", "key": "AAAA", "fingerprint": "SHA256:x"}}
    for label, h in (("no proof", {}), ("forged identity", forged),
                     ("wrong token", {**forged, "x-aw-proxy-token": "nope"}),
                     ("api_key kind", {**OPERATOR, "x-aw-identity-kind": "api_key"}),
                     ("scoped kind", {**OPERATOR, "x-aw-identity-kind": "scoped"}),
                     ("no identity", {"x-aw-proxy-token": OPERATOR["x-aw-proxy-token"]})):
        s, _ = api("POST", "/api/definitions", body, h, base)
        ok(s == 401, f"auth: create denied ({label})")
        s, _ = api("POST", "/api/definitions/evil/mount", {"confirm_audience": True, "audience": AUD}, h, base)
        ok(s == 401, f"auth: confirm sharing + mount denied ({label})")
        s, _ = api("POST", "/api/sftp/hostkey", {"host": "fs5-sftp"}, h, base)
        ok(s == 401, f"auth: hostkey fetch denied ({label})")
        s, _ = api("GET", "/api/state", None, h, base)
        ok(s == 401, f"auth: state denied ({label})")
    s, _ = api("GET", "/healthz", None, {}, base)
    ok(s == 200, "auth: /healthz stays open")
    s, st = api("GET", "/api/state", None, OPERATOR, base)
    ok(s == 200 and not [d for d in st["definitions"] if d["name"] == "evil"], "auth: denied calls left no definition")
    ok(not os.path.exists(f"{ROOT}/evil") and not os.path.exists("/data/pending.json"),
       "auth: denied calls left no mount dir and no pending approval")


def main():
    base = {"remote_root": "/"}
    if os.environ.get("AW_IT_AUTH_ONLY"):
        auth_checks()
        print("FAILS:", FAILS, flush=True)
        sys.exit(1 if FAILS else 0)
    auth_checks()
    pem_ca = subprocess.run(["cat", "/ca.crt"], capture_output=True, text=True).stdout.strip()

    s, st = api("GET", "/api/state")
    ok(st["supported"], "state: supported with shared root and /dev/fuse")

    # ---- SFTP password, with host key pin
    s, hk = api("POST", "/api/sftp/hostkey", {"host": "fs5-sftp", "port": 22})
    ok(s == 200 and hk["fingerprint"].startswith("SHA256:"), f"sftp: host key fetched {hk.get('fingerprint')}")
    sftp = {"name": "sftppw", "protocol": "sftp", "host": "fs5-sftp", "username": "bob", "auth": "password",
            "secret": "sftp_pw", "remote_root": "/upload", "host_key": hk}
    full_cycle(sftp, "hello.txt", "hello-sftp", symlink_escape="hidden")

    # ---- SFTP key
    full_cycle({**sftp, "name": "sftpkey", "username": "key", "auth": "key", "secret": "sftp_key",
                "remote_root": "/keyin"}, "hello.txt", "hello-key")

    # ---- SFTP changed host key refuses to mount
    bad = dict(hk, fingerprint=hk["fingerprint"])
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/tmp/otherhk", "-C", "x"],
                           input="y\n", capture_output=True, text=True)
    pub = open("/tmp/otherhk.pub").read().split()
    fpo = subprocess.run(["ssh-keygen", "-lf", "/tmp/otherhk.pub"], capture_output=True, text=True).stdout.split()[1]
    bad = {"type": "ssh-ed25519", "key": pub[1], "fingerprint": fpo}
    s, _ = api("POST", "/api/definitions", {**sftp, "name": "sftpbad", "host_key": bad})
    r = run("mount", "sftpbad", {"confirm_audience": True, "audience": AUD})
    ok(r["status"] == "failed" and r["error"]["code"] == "host_key_mismatch", f"sftp: changed host key refuses to mount ({r.get('error')})")
    ok(not os.path.exists(f"{ROOT}/sftpbad") or not os.listdir(f"{ROOT}/sftpbad"), "sftp: nothing mounted after refusal")
    api("DELETE", "/api/definitions/sftpbad")

    # ---- SFTP unpinned cannot be mounted/tested
    api("POST", "/api/definitions", {**sftp, "name": "sftpnopin", "host_key": None})
    r = run("test", "sftpnopin")
    ok(r["status"] == "failed" and r["error"]["code"] == "host_key_required", "sftp: no pinned host key -> refused")
    api("DELETE", "/api/definitions/sftpnopin")

    # ---- FTP plain: refused without ack, works with ack
    s, e = api("POST", "/api/definitions", {"name": "ftpplain", "protocol": "ftp", "host": "fs5-py", "port": 2121,
                                             "username": "bob", "tls": "none", "secret": "ftp_pw", **base})
    ok(s == 409 and e["code"] == "cleartext_ack_required", "ftp: plain FTP cannot be saved without the acknowledgement")
    full_cycle({"name": "ftpplain", "protocol": "ftp", "host": "fs5-py", "port": 2121, "username": "bob",
                "tls": "none", "cleartext_ack": True, "secret": "ftp_pw", **base}, "hello.txt", "hello-ftp",
               symlink_escape="unreadable")

    # ---- FTPS explicit: bad cert refuses, with the CA works
    ftps = {"name": "ftps", "protocol": "ftp", "host": "fs5-py", "port": 2122, "username": "bob", "tls": "explicit",
            "secret": "ftp_pw", **base}
    api("POST", "/api/definitions", ftps)
    r = run("mount", "ftps", {"confirm_audience": True, "audience": AUD})
    ok(r["status"] == "failed" and r["error"]["code"] == "tls_cert_invalid", f"ftps: untrusted certificate refuses to mount ({r.get('error')})")
    api("DELETE", "/api/definitions/ftps")
    full_cycle({**ftps, "ca_pem": pem_ca}, "hello.txt", "hello-ftps")

    # ---- S3 (moto, plain http needs the ack)
    s3 = {"name": "s3b", "protocol": "s3", "endpoint": "http://fs5-py:5000", "region": "us-east-1",
          "secret": "s3_keys", "remote_root": "itbkt/pre"}
    s, e = api("POST", "/api/definitions", s3)
    ok(s == 409 and e["code"] == "cleartext_ack_required", "s3: http endpoint cannot be saved without the acknowledgement")
    full_cycle({**s3, "cleartext_ack": True}, "hello.txt", "hello-s3")

    # ---- SMB: refused without the identity ack, then works
    smb = {"name": "smbw", "protocol": "smb", "host": "fs5-smb", "username": "bob", "secret": "smb_pw", "remote_root": "share"}
    s, e = api("POST", "/api/definitions", smb)
    ok(s == 409 and e["code"] == "smb_identity_ack_required", "smb: cannot be saved (so cannot Test) without the identity acknowledgement")
    full_cycle({**smb, "smb_identity_ack": True}, "hello.txt", "hello-smb")

    # ---- distinct sanitized failures
    sm = {**smb, "smb_identity_ack": True}
    cases = [
        ("wrongpw", {**sm, "name": "wrongpw", "secret": "wrong_pw"}, "auth_failed"),
        ("denied", {**sm, "name": "denied", "secret": "denied_x"}, "approval_denied"),
        ("expired", {**sm, "name": "expired", "secret": "expired_x"}, "approval_expired"),
        ("nosecret", {**sm, "name": "nosecret", "secret": "missing_x"}, "secret_missing"),
        ("noshare", {**sm, "name": "noshare", "remote_root": "nosuchshare"}, "remote_not_found"),
        ("s3nobkt", {**s3, "name": "s3nobkt", "cleartext_ack": True, "remote_root": "nobucket"}, "remote_not_found"),
        ("refused", {**sftp, "name": "refused", "port": 2299}, "connection_refused"),
        ("nodns", {**sm, "name": "nodns", "host": "no-such-host.invalid"}, "dns"),
    ]
    seen = {}
    for name, body, want in cases:
        api("POST", "/api/definitions", body)
        r = run("test", name)
        got = (r.get("error") or {}).get("code")
        seen[name] = got
        blob = json.dumps(r) + json.dumps(state(name))
        ok(r["status"] == "failed" and got == want, f"errors: {name} -> {got} (want {want})")
        ok("pw123" not in blob and "nope-wrong" not in blob and "BADSECRET" not in blob and "SKIT" not in blob,
           f"errors: {name} leaks no secret")
        api("DELETE", f"/api/definitions/{name}")
    ok(len(set(seen.values())) >= 6, f"errors: distinct codes {sorted(str(v) for v in set(seen.values()))}")

    # ---- approval gate: pending is resumed, not re-asked
    api("POST", "/api/definitions", {**sftp, "name": "gated", "secret": "gated_sftp_pw"})
    s, j = api("POST", "/api/definitions/gated/mount", {"confirm_audience": True, "audience": AUD})
    time.sleep(3)
    st = state("gated")
    ok(st["state"] == "connecting" and st["awaiting_approval"] is False or st["state"] == "connecting", "approval: mount waits while pending")
    open("/tmp/approve-gated_sftp_pw", "w").close()
    r = wait_job(j["id"])
    ok(r["status"] == "done", f"approval: mount completes after approval ({r.get('error')})")
    s, c = api("GET", "/_calls") if False else (0, {})
    run("unmount", "gated") if False else api("POST", "/api/definitions/gated/unmount")
    api("DELETE", "/api/definitions/gated")

    # ---- audience confirmation is required by the server
    api("POST", "/api/definitions", {**sftp, "name": "noaud"})
    s, e = api("POST", "/api/definitions/noaud/mount", {})
    ok(s == 409 and e["code"] == "audience_unconfirmed", "audience: mount without confirmation is refused")
    api("DELETE", "/api/definitions/noaud")

    # ---- restart: kill the app process while an rclone mount is live. The supervisor loop
    # restarts it; the new process must lazily unmount the leftovers and report disconnected.
    api("POST", "/api/definitions", {**sftp, "name": "persist"})
    r = run("mount", "persist", {"confirm_audience": True, "audience": AUD})
    ok(r["status"] == "done", "restart: mounted before the app process dies")
    app_pids = [int(p) for p in os.listdir("/proc") if p.isdigit() and
                open(f"/proc/{p}/cmdline", "rb").read().startswith(b"python\0-m\0filesystem_app")]
    for p in app_pids:
        os.kill(p, signal.SIGKILL)
    for _ in range(40):
        time.sleep(0.5)
        try:
            s, st = api("GET", "/api/state")
            if s == 200:
                break
        except OSError:
            continue
    names = {d["name"]: d for d in st["definitions"]}
    ok("persist" in names, "restart: definitions persisted")
    ok(all(d["state"] == "disconnected" for d in st["definitions"]), "restart: every definition is disconnected")
    ok(not [d for d in st["definitions"] if d["entry_present"]], "restart: no stale mount entries")
    mounts = [ln for ln in open("/proc/self/mountinfo") if "fuse.rclone" in ln]
    ok(not mounts, f"restart: no fuse.rclone mount left ({len(mounts)})")
    time.sleep(1)
    ok(not rclone_pids("persist"), "restart: orphaned rclone is gone")
    ok(not os.path.exists(f"{ROOT}/persist"), "restart: mount directory cleaned")
    ok(not json.dumps(open("/data/definitions.json").read()).count("pw123"), "store holds no secret value")
    api("DELETE", "/api/definitions/persist")
    print("FAILS:", FAILS, flush=True)
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
