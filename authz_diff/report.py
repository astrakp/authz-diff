from __future__ import annotations

import html
from typing import Any


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _evidence_rows(finding: dict) -> list[tuple[str, int | str, int | str, str]]:
    ev = finding.get("evidence") or {}
    rows = []
    for role, snap in ev.items():
        if not isinstance(snap, dict):
            continue
        rows.append((role, snap.get("status", ""), snap.get("length", ""), snap.get("error") or ""))
    return rows


def _md_table(headers: list[str], rows: list[list[Any]], numeric: set[int] | None = None) -> list[str]:
    numeric = numeric or set()
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---:" if i in numeric else "---" for i in range(len(headers))) + "|"]
    for row in rows:
        cells = [str(c).replace("|", "\\|").replace("\n", " ") for c in row]
        out.append("| " + " | ".join(cells) + " |")
    return out


def render_markdown(report: dict) -> str:
    lines = [
        "# authz-diff report",
        "",
        f"- Base URL: `{report.get('base_url', '')}`",
        f"- Roles: {', '.join('`' + r + '`' for r in report.get('roles', []))}",
        f"- Endpoints tested: {report.get('endpoint_count', 0)}",
        f"- Findings: {report.get('finding_count', 0)}",
        "",
        "## Findings",
    ]

    findings = report.get("findings") or []
    if not findings:
        lines += ["", "No findings flagged by heuristics.", ""]
    for i, f in enumerate(findings, 1):
        meta = [f"[{f.get('severity', 'INFO')}]", f.get("kind", "")]
        if f.get("confidence"):
            meta.append(f"confidence={f['confidence']}")
        if f.get("evidence_class"):
            meta.append(f"evidence={f['evidence_class']}")
        lines += ["", f"### {i}. {' '.join(meta)} — `{f.get('endpoint', '')}`", "", str(f.get("message", ""))]
        rows = _evidence_rows(f)
        if rows:
            lines += ["", "Evidence:", ""]
            lines += _md_table(["Role", "Status", "Length", "Error"], [list(r) for r in rows], {1, 2})
        if f.get("remediation"):
            lines += ["", f"Remediation: {f['remediation']}"]

    roles = report.get("roles") or []
    lines += ["", "## Endpoint matrix", ""]
    headers = ["Endpoint", "Method"] + roles + ["Flags"]
    rows = []
    for res in report.get("results") or []:
        responses = res.get("responses") or {}
        rows.append(
            [f"`{res.get('path', '')}`", res.get("method", "")]
            + [responses.get(r, {}).get("status", "-") for r in roles]
            + [len(res.get("findings") or [])]
        )
    lines += _md_table(headers, rows, set(range(2, 2 + len(roles) + 1)))
    lines += [
        "",
        "> Heuristic triage only — confirm exploitability and authorization before reporting.",
        "",
    ]
    return "\n".join(lines)


def render_html(report: dict) -> str:
    css = """
    body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0d1117;color:#e6edf3;margin:0;padding:32px;line-height:1.55}
    .wrap{max-width:1040px;margin:0 auto}h1{font-size:22px;margin:0 0 8px}h2{font-size:16px;margin:28px 0 12px;border-bottom:1px solid #30363d;padding-bottom:6px}
    h3{font-size:14px;margin:20px 0 6px}code{background:#161b22;padding:2px 5px;border-radius:4px}
    .meta{color:#8b949e;font-size:13px;margin:0 0 18px}.badge{display:inline-block;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700;margin-right:6px}
    .HIGH,.CRITICAL{background:#3d1418;color:#ff7b72}.MEDIUM{background:#3b2b10;color:#e3b341}.LOW,.INFO{background:#132b3d;color:#79c0ff}
    table{border-collapse:collapse;width:100%;font-size:12px;margin:8px 0 14px}
    th,td{border:1px solid #30363d;padding:6px 10px;text-align:left}th{background:#161b22;color:#8b949e}td.num,th.num{text-align:right}
    .msg{font-size:13px}.rem{color:#8b949e;font-size:12px}.note{color:#8b949e;font-size:12px;border-top:1px solid #30363d;padding-top:12px;margin-top:28px}
    """

    def table(headers: list[str], rows: list[list[Any]], numeric: set[int] | None = None) -> str:
        numeric = numeric or set()
        num_cls = ' class="num"'
        th = "".join(f"<th{num_cls if i in numeric else ''}>{_esc(h)}</th>" for i, h in enumerate(headers))
        tr = []
        for row in rows:
            td = "".join(f"<td{num_cls if i in numeric else ''}>{_esc(c)}</td>" for i, c in enumerate(row))
            tr.append(f"<tr>{td}</tr>")
        return f"<table><thead><tr>{th}</tr></thead><tbody>{''.join(tr)}</tbody></table>"

    roles = report.get("roles") or []
    meta = (
        f"Base URL: <code>{_esc(report.get('base_url', ''))}</code> · "
        f"Roles: {', '.join('<code>' + _esc(r) + '</code>' for r in roles)} · "
        f"Endpoints tested: {report.get('endpoint_count', 0)} · "
        f"Findings: {report.get('finding_count', 0)}"
    )
    parts = [
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        "<title>authz-diff report</title>",
        f"<style>{css}</style></head><body><div class=\"wrap\">",
        "<h1>authz-diff report</h1>",
        f"<p class=\"meta\">{meta}</p>",
        "<h2>Findings</h2>",
    ]

    findings = report.get("findings") or []
    if not findings:
        parts.append("<p class=\"msg\">No findings flagged by heuristics.</p>")
    for i, f in enumerate(findings, 1):
        sev = _esc(f.get("severity", "INFO"))
        parts.append(f"<h3>{i}. <span class=\"badge {sev}\">{sev}</span> <code>{_esc(f.get('kind', ''))}</code> — <code>{_esc(f.get('endpoint', ''))}</code></h3>")
        parts.append(f"<p class=\"msg\">{_esc(f.get('message', ''))}</p>")
        rows = _evidence_rows(f)
        if rows:
            parts.append(table(["Role", "Status", "Length", "Error"], [list(r) for r in rows], {1, 2}))
        if f.get("remediation"):
            parts.append(f"<p class=\"rem\">Remediation: {_esc(f['remediation'])}</p>")

    parts.append("<h2>Endpoint matrix</h2>")
    headers = ["Endpoint", "Method"] + roles + ["Flags"]
    rows = []
    for res in report.get("results") or []:
        responses = res.get("responses") or {}
        rows.append(
            [f"<code>{_esc(res.get('path', ''))}</code>", _esc(res.get("method", ""))]
            + [responses.get(r, {}).get("status", "-") for r in roles]
            + [len(res.get("findings") or [])]
        )
    parts.append(table(headers, rows, set(range(2, 2 + len(roles) + 1))))
    parts.append("<p class=\"note\">Heuristic triage only — confirm exploitability and authorization before reporting.</p>")
    parts.append("</div></body></html>")
    return "\n".join(parts)
