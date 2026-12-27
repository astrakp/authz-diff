# authz-diff report

- Base URL: `http://127.0.0.1:5005`
- Roles: `anon`, `userA`, `userB`, `admin`
- Endpoints tested: 4
- Findings: 8

## Findings

### 1. [HIGH] missing_auth confidence=medium evidence=unauthenticated_success — `getUserById`

Endpoint returns 200 for unauthenticated role 'anon'. If this is not intentionally public, authentication is missing.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 68 |  |
| userA | 200 | 68 |  |
| userB | 200 | 68 |  |
| admin | 200 | 68 |  |

Remediation: Enforce authentication/authorization for this endpoint or mark it explicitly public in the spec.

### 2. [HIGH] potential_bola confidence=high evidence=fingerprint_match — `getUserById`

Role 'userA' can access object owned by 'userB' (same response fingerprint). This is strong BOLA/IDOR evidence.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 68 |  |
| userA | 200 | 68 |  |
| userB | 200 | 68 |  |
| admin | 200 | 68 |  |

Remediation: Enforce object-level authorization: verify the authenticated principal owns/can access the requested object ID.

### 3. [HIGH] potential_bola confidence=high evidence=fingerprint_match — `getUserById`

Role 'admin' can access object owned by 'userB' (same response fingerprint). This is strong BOLA/IDOR evidence.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 68 |  |
| userA | 200 | 68 |  |
| userB | 200 | 68 |  |
| admin | 200 | 68 |  |

Remediation: Enforce object-level authorization: verify the authenticated principal owns/can access the requested object ID.

### 4. [HIGH] missing_auth confidence=medium evidence=unauthenticated_success — `listUsersAdmin`

Endpoint returns 200 for unauthenticated role 'anon'. If this is not intentionally public, authentication is missing.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 156 |  |
| userA | 200 | 156 |  |
| userB | 200 | 156 |  |
| admin | 200 | 156 |  |

Remediation: Enforce authentication/authorization for this endpoint or mark it explicitly public in the spec.

### 5. [HIGH] missing_auth confidence=medium evidence=unauthenticated_success — `changeEmail`

Endpoint returns 200 for unauthenticated role 'anon'. If this is not intentionally public, authentication is missing.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 92 |  |
| userA | 200 | 92 |  |
| userB | 200 | 92 |  |
| admin | 200 | 92 |  |

Remediation: Enforce authentication/authorization for this endpoint or mark it explicitly public in the spec.

### 6. [HIGH] potential_bola confidence=high evidence=fingerprint_match — `changeEmail`

Role 'userA' can access object owned by 'userB' (same response fingerprint). This is strong BOLA/IDOR evidence.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 92 |  |
| userA | 200 | 92 |  |
| userB | 200 | 92 |  |
| admin | 200 | 92 |  |

Remediation: Enforce object-level authorization: verify the authenticated principal owns/can access the requested object ID.

### 7. [HIGH] potential_bola confidence=high evidence=fingerprint_match — `changeEmail`

Role 'admin' can access object owned by 'userB' (same response fingerprint). This is strong BOLA/IDOR evidence.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 92 |  |
| userA | 200 | 92 |  |
| userB | 200 | 92 |  |
| admin | 200 | 92 |  |

Remediation: Enforce object-level authorization: verify the authenticated principal owns/can access the requested object ID.

### 8. [MEDIUM] state_change_without_clear_auth_boundary confidence=low evidence=uniform_success — `changeEmail`

State-changing POST succeeded for roles: anon, userA, userB, admin. Confirm authorization is enforced (not just authentication).

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 92 |  |
| userA | 200 | 92 |  |
| userB | 200 | 92 |  |
| admin | 200 | 92 |  |

Remediation: Enforce authentication and object/role authorization on mutating endpoints; require CSRF protections where applicable.

## Endpoint matrix

| Endpoint | Method | anon | userA | userB | admin | Flags |
|---|---|---:|---:|---:|---:|---:|
| `/api/v1/profile` | GET | 401 | 200 | 200 | 200 | 0 |
| `/api/v1/users/{id}` | GET | 200 | 200 | 200 | 200 | 3 |
| `/api/v1/admin/users` | GET | 200 | 200 | 200 | 200 | 1 |
| `/api/v1/users/{id}/email` | POST | 200 | 200 | 200 | 200 | 4 |

> Heuristic triage only — confirm exploitability and authorization before reporting.
