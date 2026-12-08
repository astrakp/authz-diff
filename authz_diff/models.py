from __future__ import annotations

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

    def resolved_path(self) -> str:
        path = self.path
        for k, v in self.path_params.items():
            path = path.replace("{" + k + "}", str(v))
        return path

    @property
    def label(self) -> str:
        return self.name or f"{self.method.upper()} {self.path}"


@dataclass
class Role:
    name: str
    token: Optional[str] = None
    headers: dict[str, str] = field(default_factory=dict)
    # extra cookies as "k=v; k2=v2"
    cookies: str = ""


@dataclass
class ResponseSnapshot:
    status: int
    length: int
    content_type: str
    body_preview: str
    headers: dict[str, str]
    error: Optional[str] = None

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
