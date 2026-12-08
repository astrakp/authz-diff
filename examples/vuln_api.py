"""Deliberately vulnerable demo API for authz-diff.

Run: python examples/vuln_api.py
Serves on http://127.0.0.1:5005

Vulns (intentional):
- GET  /api/v1/users/{id}      -> no auth, no ownership check (BOLA/IDOR)
- GET  /api/v1/admin/users     -> no auth (missing authz)
- POST /api/v1/users/{id}/email-> no auth, no ownership check (state-changing IDOR)
- GET  /api/v1/profile         -> requires Bearer token (correctly protected)
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

USERS = {
    1: {"id": 1, "name": "alice", "email": "alice@example.com", "role": "admin"},
    2: {"id": 2, "name": "bob", "email": "bob@example.com", "role": "user"},
}


class Handler(BaseHTTPRequestHandler):
    def _json(self, status: int, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        h = self.headers.get("Authorization", "")
        return h.startswith("Bearer ") and len(h) > 10

    def do_GET(self):  # noqa: N802
        if self.path == "/api/v1/profile":
            if not self._auth():
                return self._json(401, {"error": "unauthorized"})
            return self._json(200, {"id": 2, "name": "bob", "email": "bob@example.com"})
        if self.path == "/api/v1/admin/users":
            # VULN: missing authz
            return self._json(200, {"users": list(USERS.values())})
        if self.path.startswith("/api/v1/users/"):
            # VULN: no auth, no ownership check
            try:
                uid = int(self.path.rstrip("/").split("/")[-1])
            except ValueError:
                return self._json(400, {"error": "bad id"})
            user = USERS.get(uid)
            if not user:
                return self._json(404, {"error": "not found"})
            return self._json(200, user)
        return self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if self.path.startswith("/api/v1/users/") and self.path.endswith("/email"):
            # VULN: state-changing, no auth, no ownership
            try:
                uid = int(self.path.split("/")[4])
            except Exception:
                return self._json(400, {"error": "bad id"})
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw)
            except Exception:
                body = {}
            user = USERS.get(uid)
            if not user:
                return self._json(404, {"error": "not found"})
            user["email"] = body.get("email", user["email"])
            return self._json(200, {"ok": True, "user": user})
        return self._json(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        print(f"[demo] {self.address_string()} {fmt % args}")


if __name__ == "__main__":
    srv = HTTPServer(("127.0.0.1", 5005), Handler)
    print("vuln demo API on http://127.0.0.1:5005")
    srv.serve_forever()
