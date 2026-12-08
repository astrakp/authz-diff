from authz_diff.analyzer import analyze
from authz_diff.models import Endpoint, ResponseSnapshot, Role


def snap(status, length=100, body="ok"):
    return ResponseSnapshot(status=status, length=length, content_type="application/json", body_preview=body, headers={})


def test_missing_auth_on_anon_success():
    ep = Endpoint(method="GET", path="/api/profile")
    roles = [Role(name="anon", token=None), Role(name="user", token="t")]
    results = {"anon": snap(200), "user": snap(200)}
    findings = analyze(ep, results, roles)
    assert any(f.kind == "missing_auth" for f in findings)


def test_potential_bola_on_object_endpoint():
    ep = Endpoint(method="GET", path="/api/users/{id}", path_params={"id": "2"})
    roles = [Role(name="userA", token="a"), Role(name="userB", token="b")]
    results = {"userA": snap(200, body='{"id":2,"email":"victim@x.com"}'),
               "userB": snap(200, body='{"id":2,"email":"victim@x.com"}')}
    findings = analyze(ep, results, roles)
    assert any(f.kind == "potential_bola" for f in findings)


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
