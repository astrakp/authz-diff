"""Reproducible multi-tenant authorization fixture for authz-diff research.

Run: python examples/multitenant_api.py   (serves on http://127.0.0.1:5006)

Two tenants (acme, globex), users with roles, and invoices. Endpoints include
both deliberately vulnerable authorization boundaries and correctly secured
controls so detection rate and false-positive rate can be measured.

Vulnerable cases (labeled in examples/multitenant_spec.json):
  V1  GET    /api/tenants/{tenant_id}/invoices/{invoice_id}   cross-tenant BOLA + missing auth
  V2  GET    /api/tenants/{tenant_id}/members                 missing auth + tenant boundary
  V3  PATCH  /api/invoices/{id}/status                        state-changing cross-tenant IDOR

Secure controls (labeled):
  S1  GET    /api/invoices/{id}                               tenant + owner/role enforced
  S2  GET    /api/me                                          auth required, identity-scoped
  S3  GET    /api/health                                      explicitly public
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

# token -> (user_id, tenant_id, role)
USERS = {
    "tok-alice": ("alice", "acme", "user"),
    "tok-bob": ("bob", "acme", "admin"),
    "tok-carol": ("carol", "globex", "user"),
    "tok-dave": ("dave", "globex", "admin"),
}

# invoice_id -> (tenant_id, owner_id, amount, status)
INVOICES = {
    "inv-100": ("acme", "alice", 1200, "open"),
    "inv-101": ("acme", "bob", 3400, "open"),
    "inv-200": ("globex", "carol", 900, "open"),
    "inv-201": ("globex", "dave", 5100, "open"),
}

MEMBERS = {
    "acme": ["alice", "bob"],
    "globex": ["carol", "dave"],
}

_INITIAL_INVOICES = {
    k: v for k, v in INVOICES.items()
}


def reset() -> None:
    INVOICES.clear()
    INVOICES.update(_INITIAL_INVOICES)


def authenticate(headers: dict[str, str]):
    auth = headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return USERS.get(auth[len("Bearer "):].strip())


def dispatch(method: str, path: str, headers: dict[str, str], body: bytes = b"") -> tuple[int, object]:
    """Pure request dispatcher shared by the HTTP server and the in-process benchmark."""
    m = method.upper()
    principal = authenticate(headers)

    # S3: explicitly public control
    if m == "GET" and path == "/api/health":
        return 200, {"status": "ok"}

    # S2: auth required, returns only caller's identity
    if m == "GET" and path == "/api/me":
        if not principal:
            return 401, {"error": "unauthorized"}
        uid, tid, role = principal
        return 200, {"user": uid, "tenant": tid, "role": role}

    # S1: tenant + owner/role enforced
    if m == "GET" and path.startswith("/api/invoices/") and path.count("/") == 3:
        if not principal:
            return 401, {"error": "unauthorized"}
        uid, tid, role = principal
        inv_id = path.rsplit("/", 1)[-1]
        inv = INVOICES.get(inv_id)
        if not inv:
            return 404, {"error": "not found"}
        inv_tid, inv_uid, amount, status = inv
        if inv_tid != tid:
            return 403, {"error": "forbidden"}
        if role != "admin" and inv_uid != uid:
            return 403, {"error": "forbidden"}
        return 200, {"id": inv_id, "tenant": inv_tid, "owner": inv_uid, "amount": amount, "status": status}

    # V1: cross-tenant BOLA + missing auth (no identity or tenant check)
    if m == "GET" and path.startswith("/api/tenants/") and "/invoices/" in path:
        parts = path.strip("/").split("/")
        # /api/tenants/{tenant_id}/invoices/{invoice_id}
        if len(parts) == 5 and parts[0] == "api" and parts[1] == "tenants" and parts[3] == "invoices":
            inv_id = parts[4]
            inv = INVOICES.get(inv_id)
            if not inv:
                return 404, {"error": "not found"}
            inv_tid, inv_uid, amount, status = inv
            return 200, {"id": inv_id, "tenant": inv_tid, "owner": inv_uid, "amount": amount, "status": status}

    # V2: missing auth + tenant boundary (anyone can list any tenant's members)
    if m == "GET" and path.startswith("/api/tenants/") and path.endswith("/members"):
        parts = path.strip("/").split("/")
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "tenants":
            tid = parts[2]
            if tid not in MEMBERS:
                return 404, {"error": "not found"}
            return 200, {"tenant": tid, "members": MEMBERS[tid]}

    # V3: state-changing cross-tenant IDOR (any authenticated user sets any invoice status)
    if m == "PATCH" and path.startswith("/api/invoices/") and path.endswith("/status"):
        if not principal:
            return 401, {"error": "unauthorized"}
        parts = path.strip("/").split("/")
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "invoices":
            inv_id = parts[2]
            if inv_id not in INVOICES:
                return 404, {"error": "not found"}
            try:
                new_status = (json.loads(body or b"{}") or {}).get("status", "open")
            except Exception:
                return 400, {"error": "bad body"}
            tid, uid, amount, _old = INVOICES[inv_id]
            INVOICES[inv_id] = (tid, uid, amount, str(new_status))
            return 200, {"id": inv_id, "status": str(new_status)}

    return 404, {"error": "not found"}


class Handler(BaseHTTPRequestHandler):
    def _handle(self, method: str):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        status, obj = dispatch(method, self.path, dict(self.headers), body)
        payload = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802
        self._handle("GET")

    def do_PATCH(self):  # noqa: N802
        self._handle("PATCH")

    def log_message(self, fmt, *args):
        print(f"[fixture] {self.address_string()} {fmt % args}")


if __name__ == "__main__":
    srv = HTTPServer(("127.0.0.1", 5006), Handler)
    print("multi-tenant fixture on http://127.0.0.1:5006")
    srv.serve_forever()
