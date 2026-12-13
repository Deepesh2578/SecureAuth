# Authentication flows

## Credentials and cookies

| Credential | Transport | Lifetime | Notes |
| --- | --- | --- | --- |
| Access token | `Authorization: Bearer <jwt>` | 10 minutes by default | RS256, stateless, includes session ID, roles, MFA flag |
| Refresh token | `HttpOnly` cookie | 30 days by default | Opaque, rotated on every refresh, stored as SHA-256 hash |
| MFA challenge ticket | `HttpOnly` cookie | 5 minutes by default | Opaque, hashed at rest, scoped to `/api/v1/auth` |
| CSRF token | Readable `XSRF-TOKEN` cookie + `X-XSRF-TOKEN` header | Request-scoped | Required for cookie-authenticated state-changing requests |

Cookie defaults:

- Refresh cookie name: `__Secure-sa_rt` in production, `sa_rt` in dev/test.
- MFA cookie name: `__Secure-sa_mfa` in production, `sa_mfa` in dev/test.
- `HttpOnly`, `Secure` in production, `SameSite=Strict`, path `/api/v1/auth`.
- The `__Secure-` prefix is only valid together with `Secure`; configuration rejects the
  unsafe combination at startup.

The CSRF cookie is readable by JavaScript by design (`HttpOnly=false`) so the SPA can echo
its value in the `X-XSRF-TOKEN` header. The refresh and MFA cookies remain `HttpOnly`.

## 1. Registration

```text
POST /api/v1/auth/register
{ "email": "...", "password": "..." }

-> 202 Accepted
{ "message": "..." }
```

- Email is normalized (trimmed and lower-cased).
- Password policy is enforced before persistence.
- Duplicate addresses and new addresses receive the same response, preventing enumeration.
- No session or token is created.

## 2. Password login without MFA

```text
POST /api/v1/auth/login
{ "email": "...", "password": "..." }

-> 200 OK
Set-Cookie: sa_rt=<refresh>
{ "accessToken": "...", "tokenType": "Bearer", "expiresIn": 600,
  "mfaAuthenticated": false }
```

The refresh token family is created in PostgreSQL, and a `LOGIN_SUCCEEDED` audit event is
recorded.

## 3. Password login requiring MFA

Applies when the account has confirmed TOTP MFA.

```text
POST /api/v1/auth/login
{ "email": "...", "password": "..." }

-> 403 Forbidden
Set-Cookie: sa_mfa=<challenge>
{ "code": "mfa_required", "methods": ["totp", "recovery"],
  "expiresAt": "..." }
```

- No refresh cookie and no normal session are issued.
- Only the `MFA_CHALLENGE` authority is available.
- The challenge is persisted, expiring, and single-use after successful verification.
- Challenge issuance and MFA login requirements are audited.

### TOTP verification

```text
POST /api/v1/auth/mfa/verify
Cookie: sa_mfa=<challenge>
{ "code": "123456" }

-> 200 OK
Set-Cookie: sa_rt=<refresh>; sa_mfa=<cleared>
{ "accessToken": "...", "mfaAuthenticated": true }
```

- Per-ticket and per-IP rate limits apply.
- TOTP verification rejects replayed time steps.
- Failed attempts increment a challenge attempt counter and may lock the factor.
- A successful verification consumes the challenge and starts an MFA-authenticated session.

### Recovery-code verification

```text
POST /api/v1/auth/mfa/recovery
Cookie: sa_mfa=<challenge>
{ "code": "XXXX-XXXX" }

-> 200 OK
Set-Cookie: sa_rt=<refresh>; sa_mfa=<cleared>
{ "accessToken": "...", "mfaAuthenticated": true }
```

- Recovery codes are single use and stored as peppered hashes.
- Per-ticket, per-IP, and per-user limits apply.
- A successful recovery-code login revokes other sessions for that user.

## 4. Administrator enrollment requirement

An administrator account without confirmed MFA cannot obtain a normal session.

```text
POST /api/v1/auth/login
-> 403 Forbidden
Set-Cookie: sa_mfa=<enrollment challenge>
{ "code": "mfa_enrollment_required", "methods": ["totp"], "expiresAt": "..." }
```

Enrollment must be completed before the account can log in. Disabling MFA for an
administrator immediately restores this requirement.

## 5. TOTP enrollment

```text
POST /api/v1/auth/mfa/enroll
Cookie: sa_mfa=<enrollment challenge>  (or Authorization: Bearer <token>)
-> 200 OK
{ "secret": "...", "otpauthUri": "...", "qrCodeDataUri": "data:image/png;base64,..." }
```

`POST /api/v1/auth/mfa/enroll/confirm` with `{ "code": "123456" }` verifies the first code,
enables MFA, returns recovery codes, consumes the challenge, and issues a session:

```text
-> 200 OK
Set-Cookie: sa_rt=<refresh>; sa_mfa=<cleared>
{ "recoveryCodes": ["...", "..."], "accessToken": "...", "mfaAuthenticated": true }
```

Recovery codes are displayed once. Only hashes are stored.

## 6. Refresh rotation

```text
POST /api/v1/auth/refresh
Cookie: sa_rt=<refresh>

-> 200 OK
Set-Cookie: sa_rt=<new refresh>
{ "accessToken": "...", ... }
```

- The presented refresh token is marked rotated and a successor is issued.
- A short reuse grace window tolerates concurrent requests.
- Presenting an already-rotated token outside the grace window triggers reuse detection:
  the entire token family is revoked, a `TOKEN_REUSE_DETECTED` audit event is recorded, and
  the client receives `401 session_invalid`.
- If the session requires MFA but is not MFA-authenticated, refresh returns
  `403 mfa_required`.

## 7. Logout

```text
POST /api/v1/auth/logout
Cookie: sa_rt=<refresh>  (and/or Authorization: Bearer <token>)

-> 204 No Content
Set-Cookie: sa_rt=<cleared>; sa_mfa=<cleared>
```

- The refresh session is revoked if the cookie is present.
- If only a bearer token is present, the session identified by the access token is revoked.
- The access-token session identifier is added to the Redis revocation store.
- Logout is idempotent: an already invalid session still returns `204`.

## 8. Current session

```text
GET /api/v1/auth/me
Authorization: Bearer <access token>

-> 200 OK
{ "userId": "...", "sessionId": "...", "roles": ["ROLE_USER"],
  "mfaAuthenticated": false, "expiresAt": "..." }
```

A bearer token is required. Refresh and MFA challenge cookies are not sufficient.

## 9. MFA management re-authentication

Sensitive operations require both a valid access token and fresh proof of possession:

- `POST /api/v1/auth/mfa/disable`
- `POST /api/v1/auth/mfa/recovery-codes/regenerate`

```text
{ "password": "...", "factor": "totp", "code": "123456" }
```

or

```text
{ "password": "...", "factor": "recovery", "code": "XXXX-XXXX" }
```

- The password must match.
- A valid TOTP or recovery code must be supplied.
- Overlong multibyte passwords are rejected before BCrypt is called.
- Disable revokes the session and clears both auth cookies.
- Administrators are forced back into enrollment after disabling MFA.

## 10. CSRF and Origin rules

Every state-changing request is checked twice:

1. **Origin validation** – if an `Origin` (or `Referer`) is present, it must match the exact
   CORS allow-list. If neither is present and a browser auth cookie is attached, the request
   is rejected with `403`.
2. **CSRF** – requests with a refresh or MFA challenge cookie require a valid
   `X-XSRF-TOKEN` header matching the `XSRF-TOKEN` cookie.

A request with a bearer token and no auth cookie is exempt from CSRF because the browser
does not attach it automatically. Adding an auth cookie to the request re-enables CSRF.

Typical failures:

| Condition | Status | Code |
| --- | --- | --- |
| Missing/invalid CSRF token | 403 | `Forbidden` |
| Disallowed Origin | 403 | `Forbidden` |
| Missing bearer token on protected endpoint | 401 | `Unauthorized` |
| Insufficient role/authority | 403 | `Forbidden` |
| Rate limit exceeded | 429 | `rate_limited` |
| Overlong password | 401 | `invalid_credentials` |
| MFA challenge invalid/expired | 401 | `mfa_challenge_invalid` |

## 11. Request correlation

Clients may send `X-Request-Id` with 1–64 characters from `[A-Za-z0-9._-]`. SecureAuth
echoes the accepted value (or a generated UUID) in the response, stores it on the request,
uses it in audit events, and puts it in the logging MDC under `correlationId`.

This lets operators join access logs, application logs, and audit rows without logging
credentials or token values.
