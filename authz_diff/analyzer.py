from __future__ import annotations

from typing import Optional

from .models import Endpoint, Finding, ResponseSnapshot, Role

AUTH_DENY = {401, 403}
SUCCESS = set(range(200, 300))


def analyze(
    endpoint: Endpoint,
    results: dict[str, ResponseSnapshot],
    roles: list[Role],
    resolved_paths: Optional[dict[str, str]] = None,
) -> list[Finding]:
    """Compare per-role responses and emit findings.

    Heuristics only. Findings are triage candidates that require manual confirmation.
    """
    findings: list[Finding] = []
    label = endpoint.label
    baseline = roles[0] if roles else None

    # 1. Missing-auth: anonymous/no-token role gets a success on a non-public endpoint
    if not endpoint.public:
        for r in roles:
            snap = results.get(r.name)
            if not snap or snap.error:
                continue
            if _is_anon(r) and snap.status in SUCCESS:
                findings.append(
                    Finding(
                        severity="HIGH",
                        kind="missing_auth",
                        endpoint=label,
                        confidence="medium",
                        remediation="Enforce authentication/authorization for this endpoint or mark it explicitly public in the spec.",
                        message=(
                            f"Endpoint returns {snap.status} for unauthenticated role '{r.name}'. "
                            "If this is not intentionally public, authentication is missing."
                        ),
                        evidence=_evidence(results),
                    )
                )
                break

    # 2. BOLA/IDOR on object endpoints
    if endpoint.is_object_endpoint():
        successes = [
            (r, results[r.name])
            for r in roles
            if r.name in results and results[r.name].status in SUCCESS
        ]
        non_anon_success = [(r, s) for r, s in successes if not _is_anon(r)]
        anon_success = [(r, s) for r, s in successes if _is_anon(r)]

        # strongest signal: owner_role set and a different non-anon role also gets same body
        if endpoint.owner_role and endpoint.owner_role in results:
            owner_snap = results[endpoint.owner_role]
            for r, snap in non_anon_success:
                if r.name == endpoint.owner_role:
                    continue
                same_obj = _same_object(owner_snap, snap)
                sev = "HIGH" if same_obj else "MEDIUM"
                conf = "high" if same_obj else "low"
                msg = (
                    f"Role '{r.name}' can access object owned by '{endpoint.owner_role}' (same response fingerprint). "
                    "This is strong BOLA/IDOR evidence."
                ) if same_obj else (
                    f"Role '{r.name}' receives {snap.status} on an object owned by '{endpoint.owner_role}'. "
                    "Confirm the response contains the owner's object (not a generic error/empty body)."
                )
                findings.append(
                    Finding(
                        severity=sev,
                        kind="potential_bola",
                        endpoint=label,
                        confidence=conf,
                        remediation="Enforce object-level authorization: verify the authenticated principal owns/can access the requested object ID.",
                        message=msg,
                        evidence=_evidence(results),
                    )
                )

        elif len(non_anon_success) >= 2 and _share_object(non_anon_success, resolved_paths):
            # only flag cross-role access when 2+ roles hit the SAME object path.
            # distinct per-principal objects with distinct responses = correct isolation.
            fps = {s.body_sha256 for _, s in non_anon_success if s.body_sha256}
            same = len(fps) == 1
            findings.append(
                Finding(
                    severity="HIGH" if same else "MEDIUM",
                    kind="potential_bola",
                    endpoint=label,
                    confidence="high" if same and len(non_anon_success) >= 2 else "low",
                    remediation="Enforce object-level authorization and confirm responses are scoped to the caller's principal.",
                    message=(
                        f"Object endpoint succeeds for multiple authenticated roles ({', '.join(r.name for r, _ in successes)})"
                        + (" with identical response fingerprints." if same else ".")
                        + " Confirm the object belongs to a different principal."
                    ),
                    evidence=_evidence(results),
                )
            )
        elif anon_success and non_anon_success and not endpoint.public and _share_object(successes, resolved_paths):
            findings.append(
                Finding(
                    severity="MEDIUM",
                    kind="object_accessible_cross_role",
                    endpoint=label,
                    confidence="low",
                    remediation="Verify object-level ownership enforcement and intended exposure.",
                    message=(
                        f"Object endpoint accessible to anon and {', '.join(r.name for r, _ in non_anon_success)}. "
                        "Confirm object-level ownership enforcement."
                    ),
                    evidence=_evidence(results),
                )
            )

    # 3. Privileged role denied while baseline succeeded (misconfig signal)
    if baseline and baseline.name in results:
        base_snap = results[baseline.name]
        for r in roles[1:]:
            snap = results.get(r.name)
            if not snap or snap.error:
                continue
            if base_snap.status in SUCCESS and snap.status in AUTH_DENY and _is_privileged_name(r.name):
                findings.append(
                    Finding(
                        severity="LOW",
                        kind="privileged_role_denied",
                        endpoint=label,
                        confidence="medium",
                        remediation="Review role/permission mapping for this endpoint.",
                        message=(
                            f"Privileged role '{r.name}' was denied ({snap.status}) while baseline '{baseline.name}' "
                            f"succeeded ({base_snap.status}). Possible misconfiguration."
                        ),
                        evidence=_evidence(results),
                    )
                )

    # 4. Errors / 5xx
    for r in roles:
        snap = results.get(r.name)
        if not snap:
            continue
        if snap.error:
            findings.append(
                Finding(
                    severity="INFO",
                    kind="request_error",
                    endpoint=label,
                    confidence="high",
                    remediation="Check connectivity, TLS, and that the role's credentials/variables are valid.",
                    message=f"Request for role '{r.name}' failed: {snap.error}",
                    evidence=_evidence(results),
                )
            )
        elif snap.status >= 500:
            findings.append(
                Finding(
                    severity="MEDIUM",
                    kind="server_error",
                    endpoint=label,
                    confidence="medium",
                    remediation="Inspect server logs; 5xx on authz paths can hide bypasses or unsafe error handling.",
                    message=f"Role '{r.name}' triggered {snap.status} — potential unhandled auth/input path.",
                    evidence=_evidence(results),
                )
            )

    # 5. State-changing method succeeded across roles including anon/low
    if endpoint.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        snaps = [(r, results[r.name]) for r in roles if r.name in results and not results[r.name].error]
        if len(snaps) >= 2 and all(s.status in SUCCESS for _, s in snaps):
            names = [r.name for r, _ in snaps]
            if any(_is_anon(r) or not _is_privileged_name(r.name) for r, _ in snaps):
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        kind="state_change_without_clear_auth_boundary",
                        endpoint=label,
                        confidence="low",
                        remediation="Enforce authentication and object/role authorization on mutating endpoints; require CSRF protections where applicable.",
                        message=(
                            f"State-changing {endpoint.method.upper()} succeeded for roles: {', '.join(names)}. "
                            "Confirm authorization is enforced (not just authentication)."
                        ),
                        evidence=_evidence(results),
                    )
                )

    # de-dupe identical (kind, endpoint, message)
    seen = set()
    uniq: list[Finding] = []
    for f in findings:
        k = (f.kind, f.endpoint, f.message)
        if k in seen:
            continue
        seen.add(k)
        f.evidence_class = _classify_evidence(f, results)
        uniq.append(f)
    return uniq


def _classify_evidence(f: Finding, results: dict[str, ResponseSnapshot]) -> str:
    snaps = list(results.values()) if results else []
    if f.kind == "request_error":
        return "transport_error"
    if f.kind == "missing_auth":
        return "unauthenticated_success"
    if f.kind == "state_change_without_clear_auth_boundary":
        return "uniform_success"
    fps = [s.body_sha256 for s in snaps if s.status in SUCCESS and s.body_sha256]
    if fps and len(set(fps)) == 1 and len(fps) >= 2:
        return "fingerprint_match"
    statuses = {s.status for s in snaps}
    return "status_diff" if len(statuses) > 1 else "uniform_success"


def _share_object(successes, resolved_paths: Optional[dict[str, str]]) -> bool:
    """True when 2+ succeeding roles requested the same resolved path.

    Without path information, assume shared (conservative for backwards compatibility).
    """
    if not resolved_paths:
        return True
    paths = [resolved_paths.get(r.name) for r, _ in successes]
    paths = [p for p in paths if p]
    return len(set(paths)) < len(paths)


def _same_object(a: ResponseSnapshot, b: ResponseSnapshot) -> bool:
    # strong when both 2xx and body fingerprint matches (and non-empty)
    return (
        a.status in SUCCESS
        and b.status in SUCCESS
        and bool(a.body_sha256)
        and a.body_sha256 == b.body_sha256
    )


def _is_anon(role: Role) -> bool:
    n = role.name.lower()
    return (not role.token and not role.headers and not role.cookies) or n in {
        "anon",
        "anonymous",
        "unauthenticated",
        "unauth",
        "noauth",
        "none",
        "public",
    }


def _is_privileged_name(name: str) -> bool:
    n = name.lower()
    return any(x in n for x in ("admin", "owner", "root", "super", "staff", "internal"))


def _evidence(results: dict[str, ResponseSnapshot]) -> dict:
    return {
        name: {
            "status": s.status,
            "length": s.length,
            "content_type": s.content_type,
            "body_sha256": s.body_sha256,
            "url": s.url,
            "curl": s.curl,
            "error": s.error,
        }
        for name, s in results.items()
    }
