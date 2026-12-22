"""Control API behind Settings > Filesystem.

Mounting is an async job with polled status: vault approvals can take five
minutes and the Tier-2 proxy buffers whole responses, so no request is held.
"""
from __future__ import annotations

import hashlib
import json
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


def build_app(manager: Manager | None = None, clean_on_start: bool = True) -> FastAPI:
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
    def test(name: str):
        return mgr.test(name)

    @app.post("/api/definitions/{name}/mount")
    def mount(name: str, body: dict = Body(default={})):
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
        return mgr.mount(name)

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

    return app
