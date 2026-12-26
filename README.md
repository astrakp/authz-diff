# authz-diff

[![ci](https://github.com/astrakp/authz-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/astrakp/authz-diff/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)

Replay API endpoints as multiple identities and flag potential **BOLA/IDOR** and **missing-authorization** gaps — with evidence you can confirm by hand.

`authz-diff` takes an OpenAPI spec (or a small endpoint list) plus a set of roles (tokens/headers/cookies/vars), replays each endpoint as every role, and diffs the responses. Output is a triage-ready HTML/JSON/Markdown report.

> For authorized security testing only. You are responsible for having permission to test the target.

## Why

Broken Object Level Authorization (BOLA/IDOR) is the #1 API risk (OWASP API1:2023). The fastest first pass is mechanical: hit the same object endpoint as user A, user B, and anonymous — and see who gets a real response. `authz-diff` automates that pass so you spend time confirming real issues, not replaying requests by hand.

## What it does

- **OpenAPI 3.x** input (auto-discovers endpoints, synthesizes example params/bodies) or a simple endpoints JSON.
- **Multi-identity replay:** any number of roles (`anon`, `userA`, `userB`, `admin`...), each with its own token/headers/cookies/vars.
- **Per-role object IDs:** resolve `{id}` differently per role (critical for real BOLA testing).
- **Evidence-first findings:** status/length/body fingerprint, resolved URL, evidence class (`fingerprint_match`, `unauthenticated_success`, `status_diff`, …), confidence, and a redacted `curl` repro.
- **Heuristics (triage, not proof):**
  - `missing_auth` — unauthenticated role receives 2xx on a non-public endpoint
  - `potential_bola` — an object endpoint succeeds for a different principal than the owner (stronger when response fingerprints match)
  - `object_accessible_cross_role` — anon + authenticated both succeed on an object endpoint
  - `state_change_without_clear_auth_boundary` — mutating method succeeds across roles
  - `server_error` / `request_error` — 5xx or transport failures worth a look
- **Reports:** HTML (shareable), Markdown, JSON (machine-readable).
- **Safe-by-default controls:** `--dry-run`, `--max-requests`, `--only-methods`, TLS verification on by default.
- **CI-friendly:** `--fail-on high` exits non-zero when findings meet a threshold.
- **Zero runtime dependencies** (stdlib only). Python 3.10+.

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
    { "name": "userA", "token": "USER_A_JWT", "vars": { "id": "1" } },
    { "name": "userB", "token": "USER_B_JWT", "vars": { "id": "2" } },
    { "name": "admin", "token": "ADMIN_JWT",  "vars": { "id": "1" } }
  ]
}
```

Each role may also set `"headers"`, `"cookies"`, and `"vars"` (used to resolve `{id}` / `{org}` / any `{param}` in paths).

2. Define endpoints (`endpoints.json`). For BOLA, set `owner_role` and map the same object to a different principal:

```json
{
  "endpoints": [
    { "method": "GET", "path": "/api/v1/profile", "name": "getProfile" },
    {
      "method": "GET",
      "path": "/api/v1/users/{id}",
      "name": "getUserById",
      "owner_role": "userB",
      "path_params_by_role": { "userA": { "id": "2" }, "userB": { "id": "2" }, "admin": { "id": "2" } }
    },
    { "method": "GET", "path": "/api/v1/admin/users", "name": "listUsersAdmin" },
    {
      "method": "POST",
      "path": "/api/v1/users/{id}/email",
      "name": "changeEmail",
      "owner_role": "userB",
      "path_params_by_role": { "userA": { "id": "2" }, "userB": { "id": "2" }, "admin": { "id": "2" } },
      "body": { "email": "test@example.com" }
    }
  ]
}
```

3. Dry-run first (no requests sent):

```bash
authz-diff --base-url https://api.target.tld --spec endpoints.json --roles roles.json --dry-run
```

4. Run:

```bash
authz-diff \
  --base-url https://api.target.tld \
  --spec endpoints.json \
  --roles roles.json \
  --out report \
  --format both \
  --only-methods GET,POST \
  --max-requests 200
```

Output:

```text
[*] 4 endpoints x 4 roles -> https://api.target.tld (16 planned requests)
[+] wrote report.md
[+] wrote report.html
[+] wrote report.json
[!] findings: HIGH=5 MEDIUM=1
[i] heuristic triage only — confirm exploitability before reporting
```

## Demo (local)

A deliberately vulnerable demo API is included so you can see it work end-to-end:

```bash
# terminal 1 — start the vulnerable demo API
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
- `/api/v1/profile` correctly requires a Bearer token (control case).

`authz-diff` flags the vulnerable cases and reports evidence (fingerprint + redacted curl) for manual confirmation.

## Interpreting results

| Kind | What it means | Next step |
|---|---|---|
| `missing_auth` | Anon got 2xx on a non-public endpoint | Confirm it isn't meant to be public; mark `public: true` if it is. |
| `potential_bola` | A different principal accessed an owner's object (stronger when fingerprints match) | Confirm the object belongs to the other principal and the response contains real data. |
| `object_accessible_cross_role` | Anon + authed both got 2xx on an object | Confirm ownership enforcement & intended exposure. |
| `state_change_without_clear_auth_boundary` | Mutating call succeeded across roles | Verify object-level authz; confirm real state change. |
| `server_error` | 5xx on a role | Inspect; may hide an auth bypass or unsafe error path. |

**Heuristics are triage, not proof.** A finding means "look here" — confirm exploitability (different principal's object, real state change, sensitive data exposure) before reporting.

## Options

```text
--base-url URL        Target base URL (required)
--spec PATH           OpenAPI JSON or endpoints JSON (required)
--roles PATH          Roles JSON (required)
--out BASENAME        Output basename (default: authz-diff-report)
--format md|html|both|json
--timeout SECONDS     Per-request timeout (default: 10)
--insecure            Disable TLS verification (off by default)
--header 'K: V'       Extra header on every request (repeatable)
--max-requests N      Cap total requests (safety guard)
--only-methods LIST   Comma-separated methods, e.g. GET,POST
--dry-run             Print planned requests; send nothing
--fail-on none|high|medium|low|info   CI exit code threshold
```

## Limitations (honest)

- No crawler. You provide the spec/endpoints (point it at an OpenAPI spec or a Burp-exported list for coverage).
- Heuristic, not a proof engine — it surfaces candidates; you confirm impact.
- Does not handle multi-step auth flows, CSRF tokens, or refresh-token rotation (supply working tokens).
- Body comparison uses a normalized fingerprint (good for identical leaks); it does not yet do field-level semantic diffing.
- Public endpoints must be marked (`"public": true`) to avoid false `missing_auth` noise.
- Only test systems you are explicitly authorized to test.

## Research & reproducible benchmark

A controlled two-tenant authorization study ships with the repo: 3 labeled flaws (cross-tenant BOLA, missing-auth tenant enumeration, state-changing IDOR) and 3 secure controls, exercised across 5 identities / 30 requests.

```bash
PYTHONPATH=. python tools/benchmark.py
# mode=in-process  requests=30  findings=9  time=~2ms
# detection_rate=100%  false_positive_rate=0%
# counts: {"true_positive": 3, "false_negative": 0, "false_positive": 0, "true_negative": 3}
```

- Full case study (threat model, root cause, evidence, remediation, limitations): [`docs/research/multi-tenant-authorization.md`](docs/research/multi-tenant-authorization.md)
- Machine-readable results: [`docs/research/benchmark-results.json`](docs/research/benchmark-results.json)
- Fixture + labeled spec: [`examples/multitenant_api.py`](examples/multitenant_api.py), [`examples/multitenant_spec.json`](examples/multitenant_spec.json)
- Interactive demo: `python examples/multitenant_api.py` then `PYTHONPATH=. python tools/benchmark.py --http`

The benchmark is enforced in CI (`pytest`) and is a triage evaluation on a controlled fixture, not a claim of universal detection.

## Roadmap

- [ ] Har/Burp sitemap import
- [ ] Field-level response diff (highlight leaked fields)
- [ ] Auth-flow helpers (session refresh / cookie jar)
- [ ] SARIF output
- [ ] OpenAPI security-scheme aware role mapping

## Development

```bash
PYTHONPATH=. pytest -q
```

## License

MIT
