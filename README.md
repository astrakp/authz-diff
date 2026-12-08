# authz-diff

[![ci](https://github.com/astrakp/authz-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/astrakp/authz-diff/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)

Replay API endpoints as multiple roles and flag potential **IDOR/BOLA** and **missing-authorization** gaps.

It takes an OpenAPI spec (or a small JSON endpoint list) plus a set of roles (tokens/headers), replays each endpoint as every role, and diffs the responses. Output is a triage-ready HTML/JSON/Markdown report.

> Built for authorized security testing only. You are responsible for having permission to test the target.

## Why

Broken Object Level Authorization (BOLA/IDOR) is the #1 API risk (OWASP API1:2023). The fastest first pass is mechanical: hit the same object endpoint as user A, user B, and anonymous — and see who gets a 200. `authz-diff` automates that pass so you spend time confirming real issues, not replaying requests by hand.

## Features

- **OpenAPI 3.x** input (auto-discovers endpoints + synthesizes example params/bodies) or a simple endpoints JSON.
- Role-based replay: `anon`, `user`, `admin` (any number of roles; bring your own tokens/headers/cookies).
- Heuristics that flag:
  - `missing_auth` — unauthenticated role receives 2xx
  - `potential_bola` — an object endpoint (`/users/{id}`) succeeds for multiple distinct roles
  - `object_accessible_cross_role` — anon + authenticated both succeed on an object endpoint
  - `state_change_without_clear_auth_boundary` — mutating method succeeds across roles
  - `server_error` / `request_error` — 5xx or transport failures worth a look
- Reports: **HTML** (shareable), **Markdown**, **JSON** (machine-readable).
- CI-friendly: `--fail-on high` exits non-zero when findings meet a threshold.
- Zero runtime dependencies (stdlib only). Python 3.10+.

## Install

```bash
git clone https://github.com/astrakp/authz-diff.git
cd authz-diff
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

Or run without installing:

```bash
PYTHONPATH=. python -m authz_diff --help
```

## Quick start

1. Define roles (`roles.json`):

```json
{
  "roles": [
    { "name": "anon",  "token": null },
    { "name": "user",  "token": "USER_JWT_HERE" },
    { "name": "admin", "token": "ADMIN_JWT_HERE" }
  ]
}
```

Each role may also set `"headers": {"X-Api-Key": "..."}` and/or `"cookies": "session=..."`.

2. Point at a spec (OpenAPI) or an endpoint list:

```json
{
  "endpoints": [
    { "method": "GET",  "path": "/api/v1/profile" },
    { "method": "GET",  "path": "/api/v1/users/{id}", "path_params": { "id": "2" } },
    { "method": "POST", "path": "/api/v1/users/{id}/email",
      "path_params": { "id": "2" }, "body": { "email": "test@example.com" } }
  ]
}
```

3. Run:

```bash
authz-diff \
  --base-url https://api.target.tld \
  --spec examples/endpoints.json \
  --roles examples/roles.json \
  --out report \
  --format both
```

Output:

```
[*] 4 endpoints x 3 roles -> https://api.target.tld
[+] wrote report.md
[+] wrote report.html
[+] wrote report.json
[!] findings: HIGH=2 MEDIUM=1
```

See a full example: [`docs/sample-report.md`](docs/sample-report.md) (generated against the included vulnerable demo API).

## Demo (local)

A tiny vulnerable demo API is included so you can see it work end-to-end:

```bash
# terminal 1 — start the deliberately-vulnerable demo API
python examples/vuln_api.py

# terminal 2 — scan it
authz-diff --base-url http://127.0.0.1:5005 \
  --spec examples/endpoints.json \
  --roles examples/demo_roles.json \
  --out demo-report --format both
```

The demo server intentionally exposes:
- `/api/v1/users/{id}` with **no ownership check** (BOLA) and no auth.
- `/api/v1/admin/users` with **no auth**.
- `/api/v1/users/{id}/email` (state-changing) with **no auth/ownership check**.

`authz-diff` flags these so you can confirm and report them.

## Interpreting results

| Kind | What it means | Next step |
|---|---|---|
| `missing_auth` | Anon got 2xx | Confirm the endpoint isn't meant to be public. |
| `potential_bola` | Same object endpoint succeeded for 2+ authenticated roles | Confirm the object ID belongs to another principal (swap IDs). |
| `object_accessible_cross_role` | Anon + authed both got 2xx on an object | Confirm ownership enforcement & intended exposure. |
| `state_change_without_clear_auth_boundary` | Mutating call succeeded across roles | Verify authz, not just auth; try cross-principal ID. |
| `server_error` | 5xx on a role | Inspect; may hide an auth bypass or input bug. |

**Heuristics are triage, not proof.** A finding means "look here" — confirm exploitability (different principal's object, real state change) before reporting.

## Options

```
--base-url URL        Target base URL (required)
--spec PATH           OpenAPI JSON or endpoints JSON (required)
--roles PATH          Roles JSON (required)
--out BASENAME        Output basename (default: authz-diff-report)
--format md|html|both|json
--timeout SECONDS     Per-request timeout (default: 10)
--insecure            Disable TLS verification
--header 'K: V'       Extra header on every request (repeatable)
--fail-on none|high|medium|low|info   CI exit code threshold
```

## Limitations / honest notes

- No crawler. You provide the spec/endpoints (point it at a Burp-exported/OpenAPI spec for coverage).
- Heuristic, not a proof engine — it surfaces candidates; you confirm impact.
- Does not handle multi-step auth flows, CSRF tokens, or refresh-token rotation (supply working tokens).
- Body-diffing is intentionally conservative to avoid false positives on dynamic fields.

## Roadmap

- [ ] Har/Burp sitemap import
- [ ] Response-body similarity diff (highlight field-level leaks)
- [ ] Auth-flow helpers (cookie jar / session refresh)
- [ ] SARIF output

## License

MIT
