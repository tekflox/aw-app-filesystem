"""Stand-in for the workspace secrets app, for the isolated integration run
ONLY (never shipped in the image). Same two routes the scoped key allows:

  POST /secrets/<name>/read   GET /requests/<id>

Behaviour is chosen by secret name so one run can exercise every vault state:
  *             approved immediately, value from VALUES (JSON file)
  gated_*       pending until the file /tmp/approve-<name> exists, then approved
  denied_*      403 "denied by the human"
  expired_*     403 "expired with no answer"
  missing_*     404
It requires the X-Api-Key header to equal $FAKE_VAULT_KEY.
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

VALUES = json.load(open(os.environ["FAKE_VAULT_VALUES"]))
KEY = os.environ["FAKE_VAULT_KEY"]
CALLS = []


class H(BaseHTTPRequestHandler):
    def _send(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _auth(self):
        if self.headers.get("X-Api-Key") != KEY:
            self._send(401, {"detail": "bad key"})
            return False
        return True

    def do_POST(self):
        if not self._auth():
            return
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        parts = self.path.strip("/").split("/")
        if len(parts) != 3 or parts[0] != "secrets" or parts[2] != "read":
            return self._send(403, {"detail": "route not in key scope"})
        name = parts[1]
        CALLS.append(name)
        if name.startswith("denied_"):
            return self._send(403, {"detail": f"'{name}' was denied by the human."})
        if name.startswith("expired_"):
            return self._send(403, {"detail": f"the request for '{name}' expired with no answer."})
        if name.startswith("missing_") or name not in VALUES:
            return self._send(404, {"detail": f"secret '{name}' not found"})
        if name.startswith("gated_"):
            return self._send(200, {"ok": True, "status": "pending", "request_id": "req-" + name})
        self._send(200, {"ok": True, "status": "approved", "request_id": "r", "value": VALUES[name]})

    def do_GET(self):
        if not self._auth():
            return
        if self.path == "/_calls":
            return self._send(200, {"calls": CALLS})
        parts = self.path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "requests" and parts[1].startswith("req-"):
            name = parts[1][4:]
            if os.path.exists(f"/tmp/approve-{name}"):
                return self._send(200, {"ok": True, "status": "approved", "request_id": parts[1], "value": VALUES[name]})
            return self._send(200, {"ok": True, "status": "pending", "request_id": parts[1]})
        self._send(403, {"detail": "route not in key scope"})

    def log_message(self, *a):
        pass


HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
