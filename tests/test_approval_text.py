"""Vault approval text: operation, acting subject and real destination, never a
credential; a changed destination is a fresh approval (card 43d5bf3b)."""
import time

from fastapi.testclient import TestClient

from filesystem_app import models
from filesystem_app.api import build_app
from filesystem_app.mounter import approval_text, destination

from test_mounter_api import BODY, OPERATOR, TOKEN, World, authed, w  # noqa: F401
from test_control_auth import AUD, DENIED_HEADERS, snapshot

PW = "S3cr3t-pw-VALUE"


def _def(**kw):
    return models.validate({"name": "docs", "protocol": "sftp", "host": "h.example", "username": "bob",
                            "secret": "s", "remote_root": "/srv/x", "port": 2222,
                            "host_key": {"type": "ssh-ed25519", "key": "A" * 20, "fingerprint": "SHA256:a"}, **kw})


def _reasons(w):
    seen = []
    orig = w.vault_call

    def spy(method, path, body=None):
        if method == "POST":
            seen.append(body["reason"])
        return orig(method, path, body)
    w.vault._call = spy
    return seen


def test_text_names_operation_subject_and_destination():
    d = _def()
    t = approval_text("test", d, "op-1")
    m = approval_text("mount", d, "op-1")
    assert t.startswith("Test connection to sftp://h.example:2222/srv/x")
    assert m.startswith("Mount (read-only) sftp://h.example:2222/srv/x")
    assert "requested by op-1" in t and "requested by op-1" in m and t != m
    assert "requested by unknown" in approval_text("test", d, "")


def test_destination_forms_and_no_credentials():
    assert destination(_def(protocol="ftp", tls="explicit", port=21)).startswith("ftp://h.example:21/")
    s3 = {"name": "b", "protocol": "s3", "secret": "s", "remote_root": "bkt/p", "host": "", "port": 443,
          "endpoint": "https://u:hunter2@s3.example.com:9000/base?X=1"}  # validate() rejects this; belt and braces
    dest = destination(s3)
    assert dest == "s3+https://s3.example.com:9000/base/bkt/p"
    assert "hunter2" not in approval_text("mount", s3, "op-1")
    d = _def(remote_root="/a/sftp://u:pw0rd@h")
    assert "pw0rd" not in approval_text("test", d, "op-1")
    forged = approval_text("test", d, "op\n1\x00\x1b[31m" + "x" * 500)
    assert "\n" not in forged and "\x00" not in forged and len(forged) < 700


def test_vault_receives_text_via_test_and_mount(w):
    seen = _reasons(w)
    w.define(port=2222)
    w.mgr.test("docs", sync=True, actor="op-1")
    w.mgr.mount("docs", sync=True, actor="op-1")
    assert seen[0].startswith("Test connection to sftp://h.example:2222/srv")
    assert seen[1].startswith("Mount (read-only) sftp://h.example:2222/srv")
    assert all("requested by op-1" in r and "pw" not in r.replace("pw123", "") for r in seen)


def test_http_path_carries_the_signed_in_subject(w):
    seen = _reasons(w)
    c = authed(build_app(w.mgr, proxy_token=TOKEN))
    assert c.post("/api/definitions", json=BODY).status_code == 200
    jid = c.post("/api/definitions/docs/test").json()["id"]
    for _ in range(100):
        if c.get(f"/api/jobs/{jid}").json()["status"] != "running":
            break
        time.sleep(0.05)
    assert seen and "requested by op-1" in seen[0] and "h.example" in seen[0]


def test_changed_destination_needs_fresh_approval(w):
    """An approval left pending for one destination must not be resumed for another."""
    state = {"posts": 0}

    def call(method, path, body=None):
        if method == "POST":
            state["posts"] += 1
            return 200, {"status": "pending", "request_id": f"r{state['posts']}"}
        return 200, {"status": "pending"}
    w.vault._call = call
    t = [0.0]
    w.vault._clock = lambda: t.__setitem__(0, t[0] + 400) or t[0]  # deadline passes at once
    w.vault._sleep = lambda s: None
    w.define()
    r = w.mgr.test("docs", sync=True)
    assert r["status"] == "pending" and r["error"]["code"] == "approval_pending"
    w.mgr.test("docs", sync=True)                       # same destination: resumed, not re-asked
    assert state["posts"] == 1
    w.store.replace("docs", {**w.store.get("docs"), "host": "evil.example"})
    w.mgr.test("docs", sync=True)                       # moved: new text, new key, new request
    assert state["posts"] == 2
    w.store.replace("docs", {**w.store.get("docs"), "remote_root": "/other"})
    w.mgr.test("docs", sync=True)
    assert state["posts"] == 3


def test_denied_identities_reach_neither_vault_nor_text(w, monkeypatch):
    seen = _reasons(w)
    w.define()
    before = snapshot(w)
    c = TestClient(build_app(w.mgr, proxy_token=TOKEN))
    for why, h in DENIED_HEADERS.items():
        for path, body in (("/api/definitions/docs/test", None),
                           ("/api/definitions/docs/mount", {"confirm_audience": True, "audience": AUD})):
            assert c.post(path, json=body, headers=h).status_code == 401, why
    assert seen == [] and snapshot(w) == before and not w.procs


def test_trust_and_transport_fields_change_the_approval_text():
    base = _def()
    other_key = {"type": "ssh-ed25519", "key": "B" * 20, "fingerprint": "SHA256:b"}
    for change in ({"host_key": other_key}, {"auth": "key"}):
        assert approval_text("mount", {**base, **change}, "op-1") != approval_text("mount", base, "op-1")
    ftp = _def(protocol="ftp", tls="explicit", port=21)
    assert approval_text("mount", {**ftp, "tls": "implicit"}, "op-1") != approval_text("mount", ftp, "op-1")
    assert approval_text("mount", {**ftp, "tls": "none", "cleartext_ack": True}, "op-1") \
        != approval_text("mount", ftp, "op-1")
    smb = {**_def(protocol="smb", remote_root="share", smb_identity_ack=True, port=445), "domain": "A"}
    assert approval_text("mount", {**smb, "domain": "B"}, "op-1") != approval_text("mount", smb, "op-1")
    ca = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
    assert approval_text("mount", {**ftp, "ca_pem": ca}, "op-1") != approval_text("mount", ftp, "op-1")


def test_aws_s3_without_endpoint_uses_real_definition_shape():
    d = models.validate({"name": "b", "protocol": "s3", "secret": "s", "remote_root": "bkt/p", "host": "s3.eu.example.com"})
    assert d["host"] == "" and d["port"] == 443 and not d.get("endpoint")
    assert destination(d) == "s3://s3.amazonaws.com:443/bkt/p"
