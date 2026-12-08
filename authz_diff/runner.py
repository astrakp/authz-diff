from __future__ import annotations

from dataclasses import asdict
from typing import Callable, Optional

from .analyzer import analyze
from .http_client import send
from .models import Endpoint, Finding, ResponseSnapshot, Role

SendFn = Callable[[str, Endpoint, Role, float, bool, Optional[dict]], ResponseSnapshot]


def run_scan(
    base_url: str,
    endpoints: list[Endpoint],
    roles: list[Role],
    timeout: float = 10.0,
    verify_tls: bool = True,
    extra_headers: Optional[dict[str, str]] = None,
    send_fn: SendFn = send,
) -> dict:
    results = []
    all_findings: list[Finding] = []
    for ep in endpoints:
        per_role: dict[str, ResponseSnapshot] = {}
        for role in roles:
            per_role[role.name] = send_fn(base_url, ep, role, timeout, verify_tls, extra_headers)
        findings = analyze(ep, per_role, roles)
        all_findings.extend(findings)
        results.append(
            {
                "endpoint": ep.label,
                "method": ep.method.upper(),
                "path": ep.path,
                "resolved_path": ep.resolved_path(),
                "responses": {name: asdict(snap) for name, snap in per_role.items()},
                "findings": [asdict(f) for f in findings],
            }
        )
    return {
        "base_url": base_url,
        "roles": [r.name for r in roles],
        "endpoint_count": len(endpoints),
        "finding_count": len(all_findings),
        "findings": [asdict(f) for f in all_findings],
        "results": results,
    }
