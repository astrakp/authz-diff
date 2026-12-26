"""Reproducible authorization benchmark for authz-diff.

Runs authz-diff in-process against examples/multitenant_api.py — no sockets,
no live target, deterministic. Measures detection rate on known flaws and
false-positive rate on secure controls.

Run: PYTHONPATH=. python tools/benchmark.py
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Optional

from authz_diff.cli import load_roles
from authz_diff.http_client import send
from authz_diff.models import Endpoint, ResponseSnapshot, Role
from authz_diff.runner import run_scan
from authz_diff.spec import load_endpoints
from examples.multitenant_api import dispatch, reset

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "examples" / "multitenant_spec.json"
ROLES = ROOT / "examples" / "multitenant_roles.json"

# heuristic findings that are not authorization-gap claims
NON_GAP_KINDS = {"request_error"}


def local_send(
    base_url: str,
    endpoint: Endpoint,
    role: Role,
    timeout: float = 10.0,
    verify_tls: bool = True,
    extra_headers: Optional[dict[str, str]] = None,
) -> ResponseSnapshot:
    import hashlib

    headers = {"Authorization": f"Bearer {role.token}"} if role.token else {}
    headers.update(role.headers or {})
    if extra_headers:
        headers.update(extra_headers)
    if role.cookies:
        headers["Cookie"] = role.cookies
    method = endpoint.method.upper()
    path = endpoint.resolved_path(role)
    body = b""
    if endpoint.body is not None:
        body = json.dumps(endpoint.body).encode() if isinstance(endpoint.body, (dict, list)) else str(endpoint.body).encode()
        headers.setdefault("Content-Type", "application/json")
    status, obj = dispatch(method, path, headers, body)
    raw = json.dumps(obj).encode()
    try:
        norm = json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":")).encode()
    except Exception:
        norm = b" ".join(raw.split())
    return ResponseSnapshot(
        status=status,
        length=len(raw),
        content_type="application/json",
        body_preview=raw[:500].decode("utf-8", errors="replace"),
        headers={},
        body_sha256=hashlib.sha256(norm).hexdigest()[:16],
        url=base_url + path,
        method=method,
    )


def run_benchmark(use_http: bool = False, base_url: str = "http://127.0.0.1:5006") -> dict:
    started = time.perf_counter()
    reset()
    spec_data = json.loads(SPEC.read_text())
    labels = {e["name"]: e for e in spec_data["endpoints"]}
    endpoints = load_endpoints(str(SPEC))
    roles = load_roles(str(ROLES))
    send_fn = send if use_http else local_send
    report = run_scan(base_url, endpoints, roles, send_fn=send_fn)

    evaluated = []
    tp = fp = tn = fn = 0
    for r in report["results"]:
        label = labels.get(r["endpoint"], {})
        expect_flaw = bool(label.get("expect_flaw", False))
        kinds = {f["kind"] for f in r["findings"] if f["kind"] not in NON_GAP_KINDS}
        evidence_classes = sorted({f.get("evidence_class") for f in r["findings"] if f.get("evidence_class")})
        expected_kinds = set(label.get("expected_kinds") or [])
        detected = bool(kinds) and (not expected_kinds or bool(kinds & expected_kinds))
        if expect_flaw and detected:
            tp += 1
        elif expect_flaw and not detected:
            fn += 1
        elif not expect_flaw and kinds:
            fp += 1
        else:
            tn += 1
        evaluated.append({
            "endpoint": r["endpoint"],
            "method": r["method"],
            "path": r["path"],
            "expect_flaw": expect_flaw,
            "expected_kinds": sorted(expected_kinds),
            "observed_kinds": sorted(kinds),
            "evidence_classes": evidence_classes,
            "detected": detected,
            "status": "true_positive" if expect_flaw and detected else
                      "false_negative" if expect_flaw and not detected else
                      "false_positive" if kinds else "true_negative",
            "responses": {name: snap.get("status") for name, snap in r["responses"].items()},
        })

    total_flaws = tp + fn
    total_controls = tn + fp
    return {
        "fixture": "examples/multitenant_api.py",
        "spec": "examples/multitenant_spec.json",
        "roles": [r.name for r in roles],
        "mode": "http" if use_http else "in-process",
        "counts": {"true_positive": tp, "false_negative": fn, "false_positive": fp, "true_negative": tn},
        "detection_rate": round(tp / total_flaws, 4) if total_flaws else 0.0,
        "false_positive_rate": round(fp / total_controls, 4) if total_controls else 0.0,
        "total_requests": report["request_count"],
        "findings": report["finding_count"],
        "execution_time_ms": round((time.perf_counter() - started) * 1000, 2),
        "evaluated": evaluated,
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Run the reproducible authz-diff benchmark")
    p.add_argument("--http", action="store_true", help="Use live HTTP against a running multitenant_api.py")
    p.add_argument("--base-url", default="http://127.0.0.1:5006")
    p.add_argument("--json-out", default="", help="Optional path to write JSON results")
    args = p.parse_args(argv)
    result = run_benchmark(use_http=args.http, base_url=args.base_url)
    print(f"mode={result['mode']}  requests={result['total_requests']}  findings={result['findings']}  time={result['execution_time_ms']}ms")
    print(f"detection_rate={result['detection_rate']:.0%}  false_positive_rate={result['false_positive_rate']:.0%}")
    print("counts:", json.dumps(result["counts"]))
    for e in result["evaluated"]:
        flag = "OK " if e["status"] in ("true_positive", "true_negative") else "!! "
        print(f"  {flag}{e['status']:14} {e['method']:6} {e['endpoint']}  observed={e['observed_kinds']}")
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n")
        print(f"[+] wrote {out}")
    c = result["counts"]
    return 0 if c["false_negative"] == 0 and c["false_positive"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
