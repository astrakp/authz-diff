from authz_diff.models import Endpoint, ResponseSnapshot, Role
from authz_diff.runner import run_scan


def fake_send(base_url, endpoint, role, timeout, verify_tls, extra_headers):
    path = endpoint.resolved_path(role)
    if role.name == "anon":
        status = 200 if path == "/public" else 401
    elif role.name == "userA":
        status = 200
    else:
        status = 200 if path.endswith("/2") else 403
    body = f'{{"path":"{path}","role":"{role.name}"}}'
    return ResponseSnapshot(status=status, length=len(body), content_type="application/json", body_preview=body, headers={}, body_sha256=str(hash(body)))


def test_run_scan_resolves_per_role_vars():
    endpoints = [Endpoint(method="GET", path="/users/{id}", owner_role="userA",
                          path_params_by_role={"userA": {"id": "1"}, "userB": {"id": "1"}})]
    roles = [Role(name="anon"), Role(name="userA", token="a"), Role(name="userB", token="b")]
    report = run_scan("http://x", endpoints, roles, send_fn=fake_send)
    assert report["endpoint_count"] == 1
    assert report["request_count"] == 3
    paths = report["results"][0]["resolved_paths"]
    assert paths["userA"] == "/users/1"
    assert paths["userB"] == "/users/1"


def test_run_scan_max_requests():
    endpoints = [Endpoint(method="GET", path=f"/e{i}") for i in range(5)]
    roles = [Role(name="anon"), Role(name="user", token="t")]
    report = run_scan("http://x", endpoints, roles, send_fn=fake_send, max_requests=3)
    assert report["request_count"] == 3
