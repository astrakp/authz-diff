from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import Role
from .report import render_html, render_markdown
from .runner import run_scan
from .spec import load_endpoints


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="authz-diff",
        description="Replay API endpoints across roles and flag IDOR/BOLA/missing-auth gaps (authorized testing only).",
    )
    p.add_argument("--base-url", required=True, help="Base URL, e.g. https://api.example.com")
    p.add_argument(
        "--spec",
        required=True,
        help="Path to OpenAPI JSON or a JSON endpoints list ({endpoints:[{method,path,...}]})",
    )
    p.add_argument(
        "--roles",
        required=True,
        help="Path to roles JSON file (see examples/roles.json)",
    )
    p.add_argument("--out", default="authz-diff-report", help="Output basename (default: authz-diff-report)")
    p.add_argument("--format", choices=["md", "html", "both", "json"], default="both", help="Report format")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout seconds (default: 10)")
    p.add_argument("--insecure", action="store_true", help="Disable TLS verification (unsafe; off by default)")
    p.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="K:V",
        help="Extra header to send with every request (repeatable)",
    )
    p.add_argument("--fail-on", choices=["none", "high", "medium", "low", "info"], default="none",
                   help="Exit non-zero if a finding at/above this severity exists (for CI)")
    p.add_argument("--max-requests", type=int, default=0, help="Cap total requests (0 = unlimited). Safety guard for large specs.")
    p.add_argument("--only-methods", default="", help="Comma-separated methods to include, e.g. GET,POST")
    p.add_argument("--dry-run", action="store_true", help="Parse inputs and print planned requests; send nothing")
    return p


def load_roles(path: str) -> list[Role]:
    data = json.loads(Path(path).read_text())
    items = data["roles"] if isinstance(data, dict) and "roles" in data else data
    roles = []
    for r in items:
        roles.append(
            Role(
                name=r["name"],
                token=r.get("token"),
                headers=r.get("headers") or {},
                cookies=r.get("cookies") or "",
                vars=r.get("vars") or {},
            )
        )
    return roles


def parse_headers(values: list[str]) -> dict[str, str]:
    out = {}
    for v in values:
        if ":" not in v:
            raise ValueError(f"Invalid --header '{v}', expected K:V")
        k, val = v.split(":", 1)
        out[k.strip()] = val.strip()
    return out


SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    roles = load_roles(args.roles)
    endpoints = load_endpoints(args.spec)
    extra_headers = parse_headers(args.header)
    only_methods = {m.strip().upper() for m in args.only_methods.split(",") if m.strip()} or None

    if not roles:
        print("error: no roles defined", file=sys.stderr)
        return 2
    if not endpoints:
        print("error: no endpoints found in spec", file=sys.stderr)
        return 2

    planned = 0
    for ep in endpoints:
        if only_methods and ep.method.upper() not in only_methods:
            continue
        planned += len(roles)
    print(f"[*] {len(endpoints)} endpoints x {len(roles)} roles -> {args.base_url} ({planned} planned requests)")
    if args.dry_run:
        for ep in endpoints:
            if only_methods and ep.method.upper() not in only_methods:
                continue
            for role in roles:
                print(f"  {ep.method.upper():6} {ep.resolved_path(role)}  role={role.name}")
        print("[*] dry-run: no requests sent")
        return 0

    report = run_scan(
        base_url=args.base_url,
        endpoints=endpoints,
        roles=roles,
        timeout=args.timeout,
        verify_tls=not args.insecure,
        extra_headers=extra_headers or None,
        max_requests=args.max_requests,
        only_methods=only_methods,
    )

    out = Path(args.out)
    fmt = args.format
    if fmt in ("md", "both"):
        md_path = out.with_suffix(".md")
        md_path.write_text(render_markdown(report))
        print(f"[+] wrote {md_path}")
    if fmt in ("html", "both"):
        html_path = out.with_suffix(".html")
        html_path.write_text(render_html(report))
        print(f"[+] wrote {html_path}")
    if fmt in ("json", "both"):
        json_path = out.with_suffix(".json")
        json_path.write_text(json.dumps(report, indent=2))
        print(f"[+] wrote {json_path}")

    # summary
    counts: dict[str, int] = {}
    for f in report["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    if counts:
        summary = " ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda x: SEV_RANK.get(x[0], 9)))
        print(f"[!] findings: {summary}")
    else:
        print("[+] no findings flagged by heuristics")
    print("[i] heuristic triage only — confirm exploitability before reporting")

    threshold = args.fail_on
    if threshold != "none":
        limit = SEV_RANK[threshold.upper()]
        for f in report["findings"]:
            if SEV_RANK.get(f["severity"], 99) <= limit:
                return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
