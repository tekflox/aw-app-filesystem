"""Control API behind Settings > Filesystem.

Mounting is an async job with polled status: vault approvals can take five
minutes and the Tier-2 proxy buffers whole responses, so no request is held.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any

from fastapi import Body, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse

from . import hostkey, models
from .errors import FsError
from .mounter import Manager
from .store import Store
from .vault import Pending, Vault

log = logging.getLogger("filesystem.audit")
if not log.handlers:
    # uvicorn only configures its own loggers; without a handler here the INFO
    # audit line would be dropped by the root logger's WARNING default.
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("%(asctime)s %(name)s %(message)s"))
    log.addHandler(_h)
    log.setLevel(logging.INFO)

# Contract of core's reverse proxy for mounter apps (aw-workspace #97).
PROXY_TOKEN_ENV = "AW_APP_PROXY_TOKEN"
PROXY_TOKEN_HEADER = b"x-aw-proxy-token"
IDENTITY_KIND_HEADER = b"x-aw-identity-kind"
IDENTITY_SUB_HEADER = b"x-aw-identity-sub"
OPEN_PATHS = {"/healthz"}  # the only route reachable without proof
_DENIED = b'{"code":"unauthorized","message":"not authorized"}'


class ControlAuth:
    """Pure-ASGI gate in front of every route except ``/healthz``.

    Runs before routing and body parsing, so a denied request cannot reach a
    handler, a validator, the vault, a job or a subprocess. A request is let
    through only with (1) core's per-app proxy token, compared in constant
    time, and (2) a verified signed-in user identity (kind ``user`` plus a
    subject). Agents, API keys, scoped keys, guests and sibling containers
    that dial the app directly are denied. An unset token denies everything.
    """

    def __init__(self, app, token: str):
        self.app = app
        self._token = (token or "").encode()

    @staticmethod
    def _one(scope, name: bytes) -> bytes | None:
        vals = [v for k, v in scope.get("headers", []) if k.lower() == name]
        return vals[0] if len(vals) == 1 else None  # absent or duplicated -> deny

    def _actor(self, scope) -> str | None:
        if not self._token:
            return None
        got = self._one(scope, PROXY_TOKEN_HEADER)
        if got is None or not hmac.compare_digest(got, self._token):
            return None
        if (self._one(scope, IDENTITY_KIND_HEADER) or b"").strip().lower() != b"user":
            return None
        sub = (self._one(scope, IDENTITY_SUB_HEADER) or b"").strip()
        return sub.decode("latin-1") if sub else None

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        if scope["type"] == "http" and scope.get("path") in OPEN_PATHS \
                and scope.get("method") in ("GET", "HEAD"):
            return await self.app(scope, receive, send)
        actor = self._actor(scope)
        if actor is None:
            if scope["type"] == "websocket":
                return await send({"type": "websocket.close", "code": 1008})
            await send({"type": "http.response.start", "status": 401, "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(_DENIED)).encode()),
                (b"cache-control", b"no-store")]})
            return await send({"type": "http.response.body", "body": _DENIED})
        scope["aw_actor"] = actor
        if scope["type"] == "http" and scope.get("method") not in ("GET", "HEAD", "OPTIONS"):
            log.info("audit actor=%s %s %s", actor, scope.get("method"), scope.get("path"))
        await self.app(scope, receive, send)


STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


def audience_digest(audience: Any) -> str:
    apps = sorted(str(a) for a in (audience.get("apps") or [])) if isinstance(audience, dict) else []
    return hashlib.sha256(json.dumps(apps).encode()).hexdigest()[:16]


def public(d: dict, state: dict) -> dict:
    """What the UI may see. No secret values exist in a definition; ``ca_pem``
    and the pinned key are public material."""
    err = state.get("error")
    return {**d, "state": state.get("state", "disconnected"), "step": state.get("step", ""),
            "error": err, "since": state.get("since"),
            "awaiting_approval": bool(state.get("awaiting_approval")),
            "entry_present": bool(state.get("entry_present")),
            "mount_path": f"/workspace-remote/{d['name']}"}


def build_app(manager: Manager | None = None, clean_on_start: bool = True,
              proxy_token: str | None = None) -> FastAPI:
    if manager is None:
        data = os.environ.get("FS_DATA_DIR", "/data")
        manager = Manager(
            Store(data),
            Vault(os.environ.get("AW_VAULT_URL", ""), os.environ.get("AW_VAULT_KEY", ""), Pending(data)),
            root=os.environ.get("FS_MOUNT_ROOT", "/mnt/remote-mounts"),
            workdir=os.environ.get("FS_WORKDIR", "/run/fs"),
            rclone=os.environ.get("FS_RCLONE", "rclone"))
    mgr = manager
    app = FastAPI(title="aw-app-filesystem", docs_url=None, redoc_url=None, openapi_url=None)
    if clean_on_start:
        mgr.cleanup_stale()

    @app.exception_handler(FsError)
    async def _fs_error(_: Request, exc: FsError):
        return JSONResponse(exc.as_dict(), status_code=exc.status)

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/")
    @app.get("/index.html")
    def index():
        return FileResponse(os.path.join(STATIC, "index.html"), media_type="text/html",
                            headers={"Cache-Control": "no-store"})

    @app.get("/app.js")
    def js():
        return FileResponse(os.path.join(STATIC, "app.js"), media_type="text/javascript",
                            headers={"Cache-Control": "no-store"})

    @app.get("/api/state")
    def state():
        sup = mgr.support()
        return {"supported": sup["supported"], "reason": sup["reason"],
                "vault": mgr.vault.configured,
                "mount_path_pattern": "/workspace-remote/<name>",
                "definitions": [public(d, mgr.state(d["name"])) for d in mgr.store.list()]}

    @app.post("/api/definitions")
    def create(body: dict = Body(...)):
        d = models.validate(body)
        mgr.store.create(d)
        return public(d, mgr.state(d["name"]))

    @app.put("/api/definitions/{name}")
    def edit(name: str, body: dict = Body(...)):
        existing = mgr.store.get(name)
        if mgr.state(name)["state"] in ("mounted", "connecting", "unmounting") \
                or mgr.state(name).get("entry_present"):
            raise FsError("busy", "unmount this folder before editing it")
        d = models.validate({**body, "name": name}, existing)
        mgr.store.replace(name, d)
        return public(d, mgr.state(name))

    @app.delete("/api/definitions/{name}")
    def remove(name: str):
        mgr.remove(name)
        return {"ok": True}

    @app.post("/api/definitions/{name}/test")
    def test(name: str, request: Request):
        return mgr.test(name, actor=request.scope.get("aw_actor", ""))

    @app.post("/api/definitions/{name}/mount")
    def mount(name: str, request: Request, body: dict = Body(default={})):
        d = mgr.store.get(name)
        aud = (body or {}).get("audience")
        digest = audience_digest(aud) if aud else ""
        if (body or {}).get("confirm_audience"):
            if not isinstance(aud, dict) or not isinstance(aud.get("apps"), list):
                raise FsError("invalid", "audience must list the subscribing apps", field="audience")
            mgr.store.update(name, audience={"digest": digest, "apps": sorted(map(str, aud["apps"])),
                                             "agents": True, "confirmed_at": time.time()})
        elif not d.get("audience") or not digest or digest != d["audience"].get("digest"):
            raise FsError("audience_unconfirmed",
                          "the sharing disclosure has not been confirmed for the current audience")
        return mgr.mount(name, actor=request.scope.get("aw_actor", ""))

    @app.post("/api/definitions/{name}/unmount")
    def unmount(name: str):
        return mgr.unmount(name, sync=True)

    @app.get("/api/jobs/{job_id}")
    def job(job_id: str):
        return mgr.job(job_id)

    @app.post("/api/sftp/hostkey")
    def sftp_hostkey(body: dict = Body(...)):
        try:
            port = int(body.get("port") or 22)
        except (TypeError, ValueError):
            raise FsError("invalid", "port must be a number", field="port") from None
        return hostkey.fetch(str(body.get("host", "")), port)

    app.add_middleware(ControlAuth, token=os.environ.get(PROXY_TOKEN_ENV, "")
                       if proxy_token is None else proxy_token)
    return app
