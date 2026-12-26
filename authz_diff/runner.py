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
    max_requests: int = 0,
    only_methods: Optional[set[str]] = None,
) -> dict:
    results = []
    all_findings: list[Finding] = []
    request_count = 0
    skipped = 0

    for ep in endpoints:
        method = ep.method.upper()
        if only_methods and method not in only_methods:
            skipped += 1
            continue
        per_role: dict[str, ResponseSnapshot] = {}
        for role in roles:
            if max_requests and request_count >= max_requests:
                break
            per_role[role.name] = send_fn(base_url, ep, role, timeout, verify_tls, extra_headers)
            request_count += 1
        if not per_role:
            break
        resolved_paths = {r.name: ep.resolved_path(r) for r in roles if r.name in per_role}
        findings = analyze(ep, per_role, [r for r in roles if r.name in per_role], resolved_paths)
        all_findings.extend(findings)
        results.append(
            {
                "endpoint": ep.label,
                "method": method,
                "path": ep.path,
                "resolved_paths": resolved_paths,
                "public": ep.public,
                "owner_role": ep.owner_role,
                "responses": {name: asdict(snap) for name, snap in per_role.items()},
                "findings": [asdict(f) for f in findings],
            }
        )
        if max_requests and request_count >= max_requests:
            break

    return {
        "base_url": base_url,
        "roles": [r.name for r in roles],
        "endpoint_count": len(results),
        "endpoint_skipped": skipped,
        "request_count": request_count,
        "finding_count": len(all_findings),
        "findings": [asdict(f) for f in all_findings],
        "results": results,
    }
