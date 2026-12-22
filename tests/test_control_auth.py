"""Control-API authorization (card 43d5bf3b, core contract aw-workspace #97).

Every route except /healthz needs core's proxy token AND a signed-in user
identity. Denied requests must leave no trace: no definitions, no pending
approvals, no vault call, no job, no subprocess, no outbound socket.
"""
import os

import pytest
from fastapi.testclient import TestClient

from filesystem_app import hostkey
from filesystem_app.api import build_app

from test_mounter_api import BODY, OPERATOR, TOKEN, World, authed, w  # noqa: F401  (w = fixture)

AUD = {"apps": ["code-server"], "agents": True}

ROUTES = [
    ("GET", "/", None), ("GET", "/index.html", None), ("GET", "/app.js", None),
    ("GET", "/api/state", None), ("GET", "/api/jobs/x", None),
    ("POST", "/api/definitions", BODY),
    ("PUT", "/api/definitions/docs", BODY), ("DELETE", "/api/definitions/docs", None),
    ("POST", "/api/definitions/docs/test", None),
    ("POST", "/api/definitions/docs/mount", {"confirm_audience": True, "audience": AUD}),
    ("POST", "/api/definitions/docs/unmount", None),
    ("POST", "/api/sftp/hostkey", {"host": "evil.example"}),
    ("GET", "/openapi.json", None), ("GET", "/nope", None),
]

DENIED_HEADERS = {
    "no proof": {},
    "wrong token": {**OPERATOR, "x-aw-proxy-token": "wrong"},
    "token prefix": {**OPERATOR, "x-aw-proxy-token": TOKEN[:-1]},
    "empty token": {**OPERATOR, "x-aw-proxy-token": ""},
    "forged identity, no token": {"x-aw-identity-kind": "user", "x-aw-identity-sub": "op-1"},
    "token, no identity": {"x-aw-proxy-token": TOKEN},
    "token, kind none": {**OPERATOR, "x-aw-identity-kind": "none"},
    "kind api_key": {**OPERATOR, "x-aw-identity-kind": "api_key"},
    "kind scoped": {**OPERATOR, "x-aw-identity-kind": "scoped"},
    "kind guest": {**OPERATOR, "x-aw-identity-kind": "guest"},
    "kind missing": {"x-aw-proxy-token": TOKEN, "x-aw-identity-sub": "op-1"},
    "sub missing": {"x-aw-proxy-token": TOKEN, "x-aw-identity-kind": "user"},
    "sub blank": {**OPERATOR, "x-aw-identity-sub": "  "},
}


def snapshot(w):
    data = os.path.join(os.path.dirname(w.root), "data")
    files = {}
    for dp, _, fs in os.walk(data):
        for f in fs:
            files[os.path.join(dp, f)] = open(os.path.join(dp, f), "rb").read()
    return files, list(w.table), len(w.procs), list(w.run_calls)


@pytest.fixture
def armed(w, monkeypatch):
    calls = {"vault": 0, "socket": 0}
    orig = w.vault_call

    def counting(*a, **k):
        calls["vault"] += 1
        return orig(*a, **k)
    w.vault._call = counting
    monkeypatch.setattr(hostkey, "fetch", lambda *a, **k: calls.__setitem__("socket", calls["socket"] + 1))
    return w, calls


@pytest.mark.parametrize("why", list(DENIED_HEADERS))
@pytest.mark.parametrize("method,path,body", ROUTES, ids=[f"{m} {p}" for m, p, _ in ROUTES])
def test_denied_with_no_side_effect(armed, why, method, path, body):
    w, calls = armed
    before = snapshot(w)
    c = TestClient(build_app(w.mgr, proxy_token=TOKEN))
    r = c.request(method, path, json=body, headers=DENIED_HEADERS[why])
    assert r.status_code == 401 and r.json() == {"code": "unauthorized", "message": "not authorized"}
    assert snapshot(w) == before
    assert calls == {"vault": 0, "socket": 0}
    assert not w.store.list()


def test_qa_sequence_create_confirm_start_job_is_denied(armed):
    w, calls = armed
    c = TestClient(build_app(w.mgr, proxy_token=TOKEN))
    forged = {"x-aw-identity-kind": "user", "x-aw-identity-sub": "op-1"}
    assert c.post("/api/definitions", json=BODY, headers=forged).status_code == 401
    r = c.post("/api/definitions/docs/mount", json={"confirm_audience": True, "audience": AUD}, headers=forged)
    assert r.status_code == 401 and not w.store.list() and not w.procs and calls["vault"] == 0


def test_malformed_json_without_proof_is_401_not_422(armed):
    w, _ = armed
    c = TestClient(build_app(w.mgr, proxy_token=TOKEN))
    r = c.post("/api/definitions", content=b"{not json", headers={"content-type": "application/json"})
    assert r.status_code == 401


@pytest.mark.parametrize("token", ["", None])
def test_unset_or_empty_env_token_denies_everything(armed, monkeypatch, token):
    w, _ = armed
    monkeypatch.delenv("AW_APP_PROXY_TOKEN", raising=False)
    if token is None:
        app = build_app(w.mgr)  # env absent
    else:
        monkeypatch.setenv("AW_APP_PROXY_TOKEN", token)
        app = build_app(w.mgr)
    c = TestClient(app)
    for h in (OPERATOR, {**OPERATOR, "x-aw-proxy-token": ""}, {}):
        assert c.get("/api/state", headers=h).status_code == 401
    assert c.post("/api/definitions", json=BODY, headers=OPERATOR).status_code == 401
    assert c.get("/healthz").json() == {"ok": True}


def test_duplicate_proof_headers_are_denied(armed):
    w, _ = armed
    c = TestClient(build_app(w.mgr, proxy_token=TOKEN))
    r = c.get("/api/state", headers=[("x-aw-proxy-token", TOKEN), ("x-aw-proxy-token", TOKEN),
                                     ("x-aw-identity-kind", "user"), ("x-aw-identity-sub", "a")])
    assert r.status_code == 401
    r = c.get("/api/state", headers=[("x-aw-proxy-token", TOKEN), ("x-aw-identity-kind", "user"),
                                     ("x-aw-identity-kind", "api_key"), ("x-aw-identity-sub", "a")])
    assert r.status_code == 401


def test_healthz_is_open_but_only_for_get_head(armed):
    w, _ = armed
    c = TestClient(build_app(w.mgr, proxy_token=TOKEN))
    assert c.get("/healthz").status_code == 200
    assert c.post("/healthz").status_code == 401
    assert c.get("/healthz/").status_code == 401


def test_websocket_without_proof_is_closed(armed):
    from starlette.websockets import WebSocketDisconnect
    w, _ = armed
    c = TestClient(build_app(w.mgr, proxy_token=TOKEN))
    with pytest.raises(WebSocketDisconnect):
        with c.websocket_connect("/api/state"):
            pass


# ---- authorized Settings path: gates other than identity still hold ----------


def test_operator_still_needs_audience_vault_and_readonly(armed):
    w, calls = armed
    cmds, real = [], w.mgr._popen
    w.mgr._popen = lambda cmd, **kw: (cmds.append(list(cmd)), real(cmd, **kw))[1]
    c = authed(build_app(w.mgr, proxy_token=TOKEN))
    assert c.post("/api/definitions", json=BODY).status_code == 200
    assert c.post("/api/definitions/docs/mount", json={}).json()["code"] == "audience_unconfirmed"
    assert not w.procs and calls["vault"] == 0
    jid = c.post("/api/definitions/docs/mount", json={"confirm_audience": True, "audience": AUD}).json()["id"]
    import time
    for _ in range(100):
        j = c.get(f"/api/jobs/{jid}").json()
        if j["status"] != "running":
            break
        time.sleep(0.05)
    assert j["status"] == "done" and calls["vault"] >= 1  # vault approval is still asked
    assert cmds and "--read-only" in cmds[0]  # the mount itself stays read-only


def test_audit_line_names_actor_on_mutations(armed, caplog):
    w, _ = armed
    c = authed(build_app(w.mgr, proxy_token=TOKEN))
    with caplog.at_level("INFO", logger="filesystem.audit"):
        c.get("/api/state")
        c.post("/api/definitions", json=BODY)
    lines = [r.getMessage() for r in caplog.records]
    assert lines == ["audit actor=op-1 POST /api/definitions"]


def test_audit_line_reaches_stderr_with_default_logging(armed):
    """No caplog: a fresh process with only uvicorn's logging must still emit it."""
    import subprocess, sys, textwrap
    code = textwrap.dedent("""
        import sys; sys.path.insert(0, "tests")
        from fastapi.testclient import TestClient
        from filesystem_app.api import build_app
        from test_mounter_api import World, OPERATOR, TOKEN, BODY
        import tempfile, pathlib
        w = World(pathlib.Path(tempfile.mkdtemp()))
        TestClient(build_app(w.mgr, proxy_token=TOKEN), headers=OPERATOR).post("/api/definitions", json=BODY)
    """)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert "audit actor=op-1 POST /api/definitions" in r.stderr, r.stderr
