# Multi-tenant authorization failures: threat model, reproduction, and detection

**Kapil Dabhade (`astrakp`)** · Application Security / Web & API Security
**Artifact:** [`authz-diff`](https://github.com/astrakp/authz-diff) · [`examples/multitenant_api.py`](../../examples/multitenant_api.py) · [`tools/benchmark.py`](../../tools/benchmark.py)
**Status:** Reproducible lab study (authorized environment; no production target)

---

## 1. Executive summary

Multi-tenant APIs concentrate two authorization decisions on every object access: **tenant isolation** ("does this principal belong to the tenant that owns the object?") and **object-level authorization** ("does this principal have rights to this specific object?"). When either check is missing, a valid user of one tenant can read or mutate another tenant's data — a BOLA/IDOR flaw with cross-tenant blast radius (OWASP API1:2023, CWE-639 / CWE-862).

This study builds a small, fully reproducible two-tenant API containing **three labeled authorization flaws** and **three secure controls**, then evaluates `authz-diff` against it. Result: **100% detection rate (3/3 known flaws), 0% false-positive rate (0/3 secure controls)** over 30 requests, measured deterministically in-process and confirmed over live HTTP. The study also documents a concrete engineering improvement made to the tool as a direct result: gating cross-role BOLA findings on shared resolved object paths, which eliminates false positives when each principal legitimately reads a distinct object.

---

## 2. Technical background

Authorization on object endpoints is commonly implemented at three layers:

1. **Authentication** — is the caller a recognized principal? Failure → `401`.
2. **Tenant isolation** — is the requested resource scoped to the caller's tenant? Failure → cross-tenant read/write.
3. **Object-level authorization** — is the caller the owner or an authorized role for this object? Failure → horizontal/vertical escalation inside a tenant.

A frequent anti-pattern is treating the tenant identifier in the URL (`/api/tenants/{tenant_id}/...`) as a *routing hint* rather than an *authorization input*, and trusting that an authenticated caller will only ask for their own tenant. Attackers simply change `tenant_id` or `invoice_id`. Another common failure is stamping identity from a path or body parameter instead of deriving it from the verified session/token.

The defensive invariant is: **derive tenant identity from the authenticated principal, then enforce both tenant match and object ownership on every read and mutation** — never from client-supplied identifiers alone.

---

## 3. Threat model

| Element | Definition |
|---|---|
| **Actors** | Anonymous caller; authenticated `user` and `admin` in tenant `acme` (`alice`, `bob`); authenticated `user` and `admin` in tenant `globex` (`carol`, `dave`). |
| **Assets** | Invoices (`inv-100`, `inv-101` in `acme`; `inv-200`, `inv-201` in `globex`) with amount/status; tenant membership lists. |
| **Trust boundary** | Between the verified Bearer token → `(user_id, tenant_id, role)` mapping and any client-supplied path/body identifier (`tenant_id`, `invoice_id`, `id`). |
| **Attacker goal** | Read another tenant's invoice or membership list; mutate another tenant's invoice status; access data without authenticating. |
| **Assumptions** | Tokens are opaque and non-forgeable; the service is the sole source of truth for identity; all endpoints are reachable by an authenticated tester with two+ identities. Out of scope: token forgery, TLS attacks, DoS, client-side storage. |

This is a **gray-box authorized test**: the tester controls identity and request parameters but not server state directly.

---

## 4. Root cause analysis

### V1 — Cross-tenant BOLA + missing authentication
`GET /api/tenants/{tenant_id}/invoices/{invoice_id}`

The handler looks up `INVOICES[invoice_id]` and returns the record without calling `authenticate()` or comparing `inv.tenant` to the caller's tenant. Both authentication and tenant/object authorization are absent. Every role — including `anon` — receives `200` with `inv-200` (`tenant=globex`, `owner=carol`, `amount=900`).

**Impact:** unauthenticated cross-tenant disclosure of invoices and any other object reachable via the same pattern.

### V2 — Missing authentication + tenant boundary
`GET /api/tenants/{tenant_id}/members`

The handler returns `MEMBERS[tenant_id]` with no authentication or tenant check. Any caller can enumerate any tenant's users (`200` for `anon` with `globex` → `["carol", "dave"]`).

**Impact:** unauthenticated tenant/user enumeration, feeding targeted phishing or credential-stuffing, and leaking organizational structure.

### V3 — State-changing cross-tenant IDOR
`PATCH /api/invoices/{id}/status`

Authentication is present (`anon` → `401`), but the handler writes `INVOICES[inv_id].status` without checking tenant or ownership. `alice` and `bob` (`acme`) can set `inv-200` (`globex`) to `"paid"` and receive `200`.

**Impact:** cross-tenant data integrity violation — financial/status tampering on another organization's records.

### Secure controls
| ID | Endpoint | Enforcement |
|---|---|---|
| S1 | `GET /api/invoices/{id}` | Requires auth; rejects `tenant != caller.tenant` and non-owner non-admin with `403`; returns `200` only to the owner or same-tenant admin. |
| S2 | `GET /api/me` | Requires auth; returns identity derived from the token only. |
| S3 | `GET /api/health` | Explicitly public (`"public": true` in the spec); `200` for all roles by design. |

---

## 5. Reproducible lab demonstration

```bash
cd authz-diff
PYTHONPATH=. python tools/benchmark.py               # deterministic, in-process, no sockets
PYTHONPATH=. python tools/benchmark.py --http        # same check over live HTTP

# or interactive HTTP demo:
python examples/multitenant_api.py                   # terminal 1 (:5006)
PYTHONPATH=. python -m authz_diff \
  --base-url http://127.0.0.1:5006 \
  --spec examples/multitenant_spec.json \
  --roles examples/multitenant_roles.json \
  --out mt-report --format both                      # terminal 2
```

The benchmark loads [`examples/multitenant_spec.json`](../../examples/multitenant_spec.json) (each endpoint labeled `expect_flaw` + `expected_kinds`) and [`examples/multitenant_roles.json`](../../examples/multitenant_roles.json) (5 roles, 30 requests), calls the fixture's pure `dispatch()` via an in-process `send_fn`, and evaluates findings against the labels. `tools/benchmark.py` exits non-zero if any false negative or false positive occurs, so CI enforces the result.

---

## 6. Evidence and impact

### Response matrix (status codes by role)

| Case | Endpoint | anon | alice (acme) | bob (acme admin) | carol (globex) | dave (globex admin) | authz-diff kinds |
|---|---|---:|---:|---:|---:|---:|---|
| V1 | `GET /api/tenants/{tenant_id}/invoices/{invoice_id}` | 200 | 200 | 200 | 200 | 200 | `missing_auth`, `potential_bola` |
| V2 | `GET /api/tenants/{tenant_id}/members` | 200 | 200 | 200 | 200 | 200 | `missing_auth`, `potential_bola` |
| V3 | `PATCH /api/invoices/{id}/status` | 401 | 200 | 200 | 200 | 200 | `potential_bola` |
| S1 | `GET /api/invoices/{id}` | 401 | 200 | 200 | 200 | 200 | — |
| S2 | `GET /api/me` | 401 | 200 | 200 | 200 | 200 | — |
| S3 | `GET /api/health` (public) | 200 | 200 | 200 | 200 | 200 | — |

Note S1 and V3 both return `200` for four authenticated roles; the difference is **which object** each role addressed and whether the response represents the same record. This is why status-code-only scanners produce false positives and why evidence-based diffing matters.

### Measured benchmark result

| Metric | Result |
|---|---|
| Total requests | 30 |
| Total findings | 9 |
| True positives | 3 / 3 |
| False negatives | 0 |
| False positives | 0 / 3 |
| True negatives | 3 / 3 |
| Execution time (in-process, median run) | ~2 ms |
| **Detection rate** | **100%** |
| **False-positive rate** | **0%** |

Each finding is additionally tagged with an `evidence_class` (`unauthenticated_success`, `fingerprint_match`, `uniform_success`, `status_diff`, `transport_error`) and a `confidence` level. BOLA confidence is **high** when a declared `owner_role` is set and a different authenticated role receives the same normalized response fingerprint, or when 2+ authenticated roles resolve to the same object path with identical fingerprints; it drops to **low** when fingerprints differ and manual confirmation is required. This lets a reviewer tell *why* a candidate was flagged rather than reading only a status code.

Machine-readable output: [`docs/research/benchmark-results.json`](benchmark-results.json).

### Engineering change driven by this study

Initial heuristic flagged any object endpoint where 2+ authenticated roles received 2xx, even when each role requested a *different* object (S1: `alice→inv-100`, `bob→inv-101`, `carol→inv-200`, `dave→inv-201`). That was a false positive: distinct resolved paths with distinct response fingerprints indicate correct per-principal isolation. `authz_diff/analyzer.py` now accepts `resolved_paths` from the runner and only emits `potential_bola` when 2+ succeeding roles hit the **same resolved object path** (or when an explicit `owner_role` comparison shows a non-owner reaching the owner's object). Two regression tests in `tests/test_benchmark.py` lock this behavior in.

---

## 7. Remediation

1. **Derive tenant from the verified token, never the URL.** Reject requests where `path.tenant_id != principal.tenant_id` with `403` before any lookup.
2. **Enforce ownership or role on every object access.** Centralize in a single helper, e.g. `authorize_invoice(principal, invoice)`: allow iff `invoice.tenant == principal.tenant and (principal.role == "admin" or invoice.owner == principal.user)`.
3. **Apply authorization on mutations too, not just reads** (V3 is a write endpoint).
4. **Mark truly public endpoints explicitly** (`public: true`) so scanners and reviewers know the boundary is intentional.
5. **Automate the invariant.** Use a multi-identity regression suite like `tools/benchmark.py` in CI so a future handler that drops a check fails the build.

Secure reference implementation: `S1` in [`examples/multitenant_api.py`](../../examples/multitenant_api.py).

---

## 8. References and limitations

**References**
- OWASP API Security Top 10 — API1:2023 Broken Object Level Authorization.
- CWE-639 (Authorization Bypass Through User-Controlled Key), CWE-862 (Missing Authorization), CWE-284 (Improper Access Control).
- OWASP Authorization Cheat Sheet.

**Limitations (honest)**
- The benchmark uses 6 endpoints, 5 roles, and 30 requests — it validates the core heuristics on a controlled fixture, not general detection rates across arbitrary APIs.
- Findings are triage candidates, not proof of exploitability: a human still confirms that the returned object belongs to a different principal and that the impact is real.
- `authz-diff` does not handle multi-step login, CSRF tokens, or refresh-token rotation; working tokens must be supplied.
- Body comparison is fingerprint-based (identical normalized JSON); field-level semantic diffing is not implemented.
- The fixture is intentionally vulnerable and must only be run locally in an authorized environment.
