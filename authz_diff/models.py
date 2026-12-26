from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Endpoint:
    method: str
    path: str  # may contain {id} templates
    name: str = ""
    body: Optional[Any] = None
    query: dict[str, str] = field(default_factory=dict)
    path_params: dict[str, str] = field(default_factory=dict)  # values to substitute
    # per-role overrides: {"userA": {"id": "1"}, "userB": {"id": "2"}}
    path_params_by_role: dict[str, dict[str, str]] = field(default_factory=dict)
    public: bool = False  # mark intentionally-public endpoints to suppress missing_auth
    owner_role: str = ""  # role that owns the object referenced by this endpoint

    def resolved_path(self, role: "Role | None" = None) -> str:
        path = self.path
        params = dict(self.path_params)
        # fill missing template vars from any per-role mapping (stable default)
        for _role, mapping in (self.path_params_by_role or {}).items():
            for k, v in mapping.items():
                params.setdefault(k, v)
        if role:
            # role-level default vars, then endpoint per-role overrides
            for k, v in (role.vars or {}).items():
                params.setdefault(k, v)
            if role.name in self.path_params_by_role:
                params.update(self.path_params_by_role[role.name])
        for k, v in params.items():
            path = path.replace("{" + k + "}", str(v))
        return path

    @property
    def label(self) -> str:
        return self.name or f"{self.method.upper()} {self.path}"

    def is_object_endpoint(self) -> bool:
        return "{" in self.path and "}" in self.path


@dataclass
class Role:
    name: str
    token: Optional[str] = None
    headers: dict[str, str] = field(default_factory=dict)
    # extra cookies as "k=v; k2=v2"
    cookies: str = ""
    vars: dict[str, str] = field(default_factory=dict)  # e.g. {"id": "2", "org": "acme"}


@dataclass
class ResponseSnapshot:
    status: int
    length: int
    content_type: str
    body_preview: str
    headers: dict[str, str]
    error: Optional[str] = None
    body_sha256: str = ""
    url: str = ""
    method: str = ""
    curl: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


@dataclass
class Finding:
    severity: str  # CRITICAL/HIGH/MEDIUM/LOW/INFO
    kind: str
    endpoint: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)
    confidence: str = "medium"  # low/medium/high
    evidence_class: str = ""  # fingerprint_match / status_diff / unauthenticated_success / uniform_success / transport_error
    remediation: str = ""


def fingerprint_body(body: bytes) -> str:
    if not body:
        return ""
    # normalize trivial whitespace for stability
    try:
        obj = json.loads(body)
        norm = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    except Exception:
        norm = b" ".join(body.split())
    return hashlib.sha256(norm).hexdigest()[:16]
