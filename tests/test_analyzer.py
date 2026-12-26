from authz_diff.analyzer import analyze
from authz_diff.models import Endpoint, ResponseSnapshot, Role, fingerprint_body


def snap(status, length=100, body="ok"):
    b = body.encode() if isinstance(body, str) else body
    return ResponseSnapshot(status=status, length=length, content_type="application/json", body_preview=body if isinstance(body, str) else body.decode(), headers={}, body_sha256=fingerprint_body(b))


def test_missing_auth_on_anon_success():
    ep = Endpoint(method="GET", path="/api/profile")
    roles = [Role(name="anon", token=None), Role(name="user", token="t")]
    results = {"anon": snap(200), "user": snap(200)}
    findings = analyze(ep, results, roles)
    assert any(f.kind == "missing_auth" and f.severity == "HIGH" for f in findings)


def test_public_endpoint_not_flagged_missing_auth():
    ep = Endpoint(method="GET", path="/health", public=True)
    roles = [Role(name="anon", token=None), Role(name="user", token="t")]
    results = {"anon": snap(200), "user": snap(200)}
    findings = analyze(ep, results, roles)
    assert not any(f.kind == "missing_auth" for f in findings)


def test_potential_bola_on_object_endpoint_same_fingerprint():
    ep = Endpoint(method="GET", path="/api/users/{id}", path_params={"id": "2"})
    roles = [Role(name="userA", token="a"), Role(name="userB", token="b")]
    body = '{"id":2,"email":"victim@x.com"}'
    results = {"userA": snap(200, body=body), "userB": snap(200, body=body)}
    findings = analyze(ep, results, roles)
    f = [x for x in findings if x.kind == "potential_bola"]
    assert f and f[0].severity == "HIGH" and f[0].confidence == "high"


def test_bola_owner_role_different_principal_same_body():
    ep = Endpoint(method="GET", path="/api/users/{id}", owner_role="userB", path_params={"id": "2"})
    roles = [Role(name="userA", token="a"), Role(name="userB", token="b")]
    body = '{"id":2,"email":"victim@x.com"}'
    results = {"userA": snap(200, body=body), "userB": snap(200, body=body)}
    findings = analyze(ep, results, roles)
    f = [x for x in findings if x.kind == "potential_bola"]
    assert f and f[0].confidence == "high"
    assert "userB" in f[0].message


def test_owner_role_denied_for_other_user_no_bola():
    ep = Endpoint(method="GET", path="/api/users/{id}", owner_role="userB", path_params={"id": "2"})
    roles = [Role(name="userA", token="a"), Role(name="userB", token="b")]
    results = {"userA": snap(403, body='{"error":"denied"}'), "userB": snap(200, body='{"id":2}')}
    findings = analyze(ep, results, roles)
    assert not any(f.kind == "potential_bola" for f in findings)


def test_no_finding_when_anon_denied():
    ep = Endpoint(method="GET", path="/api/profile")
    roles = [Role(name="anon", token=None), Role(name="user", token="t")]
    results = {"anon": snap(401), "user": snap(200)}
    findings = analyze(ep, results, roles)
    assert not any(f.kind == "missing_auth" for f in findings)


def test_state_change_flagged():
    ep = Endpoint(method="DELETE", path="/api/users/{id}", path_params={"id": "2"})
    roles = [Role(name="userA", token="a"), Role(name="userB", token="b")]
    results = {"userA": snap(200), "userB": snap(200)}
    findings = analyze(ep, results, roles)
    kinds = {f.kind for f in findings}
    assert "potential_bola" in kinds or "state_change_without_clear_auth_boundary" in kinds


def test_server_error_flagged():
    ep = Endpoint(method="GET", path="/api/profile")
    roles = [Role(name="user", token="t")]
    results = {"user": snap(500, body="oops")}
    findings = analyze(ep, results, roles)
    assert any(f.kind == "server_error" and f.severity == "MEDIUM" for f in findings)


def test_potential_bola_different_fingerprints_low_confidence():
    ep = Endpoint(method="GET", path="/api/users/{id}", path_params={"id": "2"})
    roles = [Role(name="userA", token="a"), Role(name="userB", token="b")]
    results = {"userA": snap(200, body='{"id":2,"owner":"userA"}'),
               "userB": snap(200, body='{"id":2,"owner":"userB"}')}
    findings = analyze(ep, results, roles)
    f = [x for x in findings if x.kind == "potential_bola"]
    assert f and f[0].severity == "MEDIUM" and f[0].confidence == "low"
