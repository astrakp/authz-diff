from authz_diff.analyzer import analyze
from authz_diff.models import Endpoint, ResponseSnapshot, Role
from tools.benchmark import run_benchmark


def snap(status, body):
    return ResponseSnapshot(status=status, length=len(body), content_type="application/json",
                            body_preview=body, headers={}, body_sha256=str(hash(body)))


def test_distinct_per_principal_objects_not_flagged():
    ep = Endpoint(method="GET", path="/api/invoices/{id}")
    roles = [Role(name="alice", token="a"), Role(name="bob", token="b")]
    results = {"alice": snap(200, '{"id":"inv-100"}'), "bob": snap(200, '{"id":"inv-101"}')}
    paths = {"alice": "/api/invoices/inv-100", "bob": "/api/invoices/inv-101"}
    findings = analyze(ep, results, roles, paths)
    assert not any(f.kind == "potential_bola" for f in findings)


def test_same_object_across_roles_flagged():
    ep = Endpoint(method="GET", path="/api/invoices/{id}")
    roles = [Role(name="alice", token="a"), Role(name="bob", token="b")]
    body = '{"id":"inv-100"}'
    results = {"alice": snap(200, body), "bob": snap(200, body)}
    paths = {"alice": "/api/invoices/inv-100", "bob": "/api/invoices/inv-100"}
    findings = analyze(ep, results, roles, paths)
    assert any(f.kind == "potential_bola" and f.severity == "HIGH" for f in findings)


def test_benchmark_100pct_detection_zero_false_positives():
    result = run_benchmark()
    assert result["detection_rate"] == 1.0
    assert result["false_positive_rate"] == 0.0
    assert result["counts"] == {"true_positive": 3, "false_negative": 0, "false_positive": 0, "true_negative": 3}


def test_evidence_classification():
    result = run_benchmark()
    by_name = {e["endpoint"]: e for e in result["evaluated"]}
    assert "unauthenticated_success" in by_name["V1_cross_tenant_invoice_read"]["evidence_classes"]
    assert "fingerprint_match" in by_name["V3_cross_tenant_status_change"]["evidence_classes"]
    assert result["execution_time_ms"] >= 0
