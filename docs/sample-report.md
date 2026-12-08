# authz-diff report

- Base URL: `http://127.0.0.1:5005`
- Roles: `anon`, `user`
- Endpoints tested: 4
- Findings: 6

## Findings

### 1. [HIGH] missing_auth — `getUserById`

Endpoint returns 200 for unauthenticated role 'anon'. If this is not intentionally public, auth is missing.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 68 |  |
| user | 200 | 68 |  |

### 2. [HIGH] missing_auth — `listUsersAdmin`

Endpoint returns 200 for unauthenticated role 'anon'. If this is not intentionally public, auth is missing.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 156 |  |
| user | 200 | 156 |  |

### 3. [HIGH] missing_auth — `changeEmail`

Endpoint returns 200 for unauthenticated role 'anon'. If this is not intentionally public, auth is missing.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 91 |  |
| user | 200 | 91 |  |

### 4. [MEDIUM] object_accessible_cross_role — `getUserById`

Object endpoint accessible to anon and user. Confirm object-level ownership enforcement.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 68 |  |
| user | 200 | 68 |  |

### 5. [MEDIUM] object_accessible_cross_role — `changeEmail`

Object endpoint accessible to anon and user. Confirm object-level ownership enforcement.

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 91 |  |
| user | 200 | 91 |  |

### 6. [MEDIUM] state_change_without_clear_auth_boundary — `changeEmail`

State-changing POST succeeded for roles: anon, user. Confirm authz is enforced (not just authentication).

Evidence:

| Role | Status | Length | Error |
|---|---:|---:|---|
| anon | 200 | 91 |  |
| user | 200 | 91 |  |

## Endpoint matrix

| Endpoint | Method | anon | user | Flags |
|---|---|---:|---:|---:|
| `/api/v1/profile` | GET | 401 | 200 | 0 |
| `/api/v1/users/{id}` | GET | 200 | 200 | 2 |
| `/api/v1/admin/users` | GET | 200 | 200 | 1 |
| `/api/v1/users/{id}/email` | POST | 200 | 200 | 3 |

