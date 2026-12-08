from __future__ import annotations

from .models import Endpoint, Finding, ResponseSnapshot, Role

AUTH_DENY = {401, 403}
NOT_FOUND = {404, 405}
SUCCESS = set(range(200, 300))


def analyze(
    endpoint: Endpoint,
    results: dict[str, ResponseSnapshot],
    roles: list[Role],
) -> list[Finding]:
    """Compare per-role responses and emit findings.

    `roles` is ordered; the first role is treated as the baseline (typically the
    lowest-privilege / anonymous role) when present.
    """
    findings: list[Finding] = []
    label = endpoint.label
    # Index by role name for convenience
    by_name = {r.name: r for r in roles}
    baseline = roles[0] if roles else None

    # 1. Missing-auth: anonymous/no-token role gets a success on a non-public-looking endpoint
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
                    message=(
                        f"Endpoint returns {snap.status} for unauthenticated role '{r.name}'. "
                        "If this is not intentionally public, auth is missing."
                    ),
                    evidence=_evidence(results),
                )
            )
            break

    # 2. BOLA/IDOR: low-priv (or any non-admin) gets success on a templated object endpoint
    # that a higher-priv role also gets — and the bodies look meaningfully similar/real.
    if "{" in endpoint.path and "}" in endpoint.path:
        successes = [
            (r, results[r.name])
            for r in roles
            if r.name in results and results[r.name].status in SUCCESS
        ]
        # if 2+ distinct roles succeed on an object-id endpoint, flag as potential BOLA
        if len(successes) >= 2:
            # de-dupe: if baseline is anon and also succeeds, missing_auth already fired; still
            # flag BOLA when a low-priv authenticated role succeeds alongside another role.
            non_anon_success = [(r, s) for r, s in successes if not _is_anon(r)]
            anon_success = [(r, s) for r, s in successes if _is_anon(r)]
            if len(non_anon_success) >= 2:
                findings.append(
                    Finding(
                        severity="HIGH",
                        kind="potential_bola",
                        endpoint=label,
                        message=(
                            f"Object endpoint succeeds for multiple roles ({', '.join(r.name for r, _ in successes)}). "
                            "Verify the object belongs to a different principal (BOLA/IDOR)."
                        ),
                        evidence=_evidence(results),
                    )
                )
            elif anon_success and non_anon_success:
                # missing_auth already covers anon; add BOLA note only if >1 non-anon or just escalate context
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        kind="object_accessible_cross_role",
                        endpoint=label,
                        message=(
                            f"Object endpoint accessible to anon and {', '.join(r.name for r,_ in non_anon_success)}. "
                            "Confirm object-level ownership enforcement."
                        ),
                        evidence=_evidence(results),
                    )
                )

    # 3. Auth inconsistency: baseline denied but another lower-trust role name suggests
    #    unexpected success (covered above) — also flag the inverse: higher-priv denied, lower succeeded.
    if baseline and baseline.name in results:
        base_snap = results[baseline.name]
        for r in roles[1:]:
            snap = results.get(r.name)
            if not snap or snap.error:
                continue
            if base_snap.status in AUTH_DENY and snap.status in SUCCESS and not _is_privileged_name(r.name):
                # weird: "higher" (later) role considered lower-trust by name got in while baseline denied?
                # skip — ambiguous. real signal is the other way handled by missing_auth/bola.
                pass
            if base_snap.status in SUCCESS and snap.status in AUTH_DENY and _is_privileged_name(r.name):
                findings.append(
                    Finding(
                        severity="LOW",
                        kind="privileged_role_denied",
                        endpoint=label,
                        message=(
                            f"Privileged role '{r.name}' was denied ({snap.status}) while baseline '{baseline.name}' "
                            f"succeeded ({base_snap.status}). Possible misconfiguration."
                        ),
                        evidence=_evidence(results),
                    )
                )

    # 4. Error / suspicious server errors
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
                    message=f"Role '{r.name}' triggered {snap.status} — potential unhandled auth/input path.",
                    evidence=_evidence(results),
                )
            )

    # 5. Uniform 200 for all roles on a state-changing method with no auth signals
    if endpoint.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        snaps = [(r, results[r.name]) for r in roles if r.name in results and not results[r.name].error]
        if len(snaps) >= 2 and all(s.status in SUCCESS for _, s in snaps):
            names = [r.name for r, _ in snaps]
            # only flag if an anon/low role is among them
            if any(_is_anon(r) or not _is_privileged_name(r.name) for r, _ in snaps):
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        kind="state_change_without_clear_auth_boundary",
                        endpoint=label,
                        message=(
                            f"State-changing {endpoint.method.upper()} succeeded for roles: {', '.join(names)}. "
                            "Confirm authz is enforced (not just authentication)."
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
        uniq.append(f)
    return uniq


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
            "error": s.error,
        }
        for name, s in results.items()
    }
