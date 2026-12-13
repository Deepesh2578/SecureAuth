# Architecture

## Context

```text
Browser / API client
        |
        | HTTPS (TLS terminated by the deployment)
        v
+-------------------------------+          +------------------+
| SecureAuth (Spring Boot)      |  JDBC    | PostgreSQL 17    |
|                               |--------->| users, roles,    |
|  Servlet filters              |          | refresh tokens,  |
|  Spring Security chain        |          | MFA, audit       |
|  Controllers / services       |          +------------------+
|                               |
|                               |  Redis   +------------------+
|                               |--------->| rate limits,     |
|                               |          | revocation       |
+-------------------------------+          +------------------+
```

SecureAuth is a single stateless web application. It keeps no HTTP session; authentication
state lives in signed access tokens, rotating refresh cookies, short-lived MFA challenge
cookies, PostgreSQL, and Redis.

### Local Docker Compose topology (demonstration)

```text
Browser
  |
  | http://localhost:8080 (loopback only; no TLS in the local demo)
  v
+--------------------------------------+
| proxy: nginx unprivileged            |
|  /          -> SPA static files      |
|  /api/      -> backend:8080          |
+------------------+-------------------+
                   | internal app network, fixed addresses
                   v
+--------------------------------------+
| backend: Spring Boot, prod profile   |
|  non-root, read-only root FS         |
|  JWT key at /run/secrets/            |
+------------------+-------------------+
                   |
        +----------+----------+
        |                     |
        v                     v
+---------------+     +---------------+
| PostgreSQL 17 |     | Redis 7       |
| named volume  |     | named volume  |
+---------------+     +---------------+
```

The SPA and API are same-origin. The proxy overwrites `X-Forwarded-For` with the observed
peer and removes `Forwarded`; the backend trusts only the proxy's fixed address and uses
`X_FORWARDED_FOR`. PostgreSQL and Redis are internal only; no backend, database, or cache
port is published. See [DOCKER.md](DOCKER.md) for operational details and the
local-demonstration-versus-production distinction.

## Runtime components

### HTTP and security pipeline

1. `RequestCorrelationFilter` (servlet filter, highest precedence) validates or generates an
   `X-Request-Id`, stores it on the request, echoes it in the response, and puts it in the
   SLF4J MDC.
2. `OriginValidationFilter` rejects state-changing requests with an unknown `Origin` (or
   `Referer`) when browser auth cookies are present.
3. Spring Security's filter chain applies CORS, CSRF, JWT authentication, MFA challenge
   authentication, authorization rules, and security headers.
4. Controllers call application services. Services raise typed exceptions that are mapped to
   RFC 7807 problem responses by `ApiExceptionHandler`.

### Package responsibilities

| Package | Responsibility |
| --- | --- |
| `auth` | Registration, password login, refresh rotation, logout, rate-limit buckets |
| `token` | Refresh-token persistence, rotation, cookie issuance, hashing |
| `security.jwt` | RS256 signing, parsing, claim validation, bearer filter |
| `security.revocation` | Redis-backed access-token revocation, fail-closed policy |
| `security.web` | Filter chain, CSRF matcher, Origin validation, correlation, auth principals |
| `mfa` | TOTP secrets, challenges, recovery codes, MFA management, re-authentication |
| `recovery` | Recovery-code persistence and hashing |
| `role` / `user` | Identity aggregate, roles, and assignments |
| `audit` | Append-only audit events |
| `common` | Client metadata, trusted-proxy IP resolution, cryptographic helpers |
| `config` | Typed configuration properties, OpenAPI metadata |
| `infrastructure` | Redis rate limiter and infrastructure adapters |
| `exception` | Problem-detail mapping and error codes |

### Data stores

PostgreSQL is the source of truth:

- `users`, `roles`, `user_roles`
- `refresh_token_families`, `refresh_tokens`
- `mfa_configurations`, `mfa_challenges`, `recovery_codes`
- `audit_events`

Redis holds only ephemeral security state:

- rate-limit counters with TTLs
- revoked access-token identifiers with TTLs

Raw emails and refresh tokens are never used directly as Redis keys; they are hashed with
SHA-256 first.

## Key design decisions

### Stateless access tokens plus rotating refresh tokens

Access tokens are short-lived RS256 JWTs. Refresh tokens are opaque random values stored as
hashes in PostgreSQL and delivered in an `HttpOnly` cookie. Each refresh rotates the token.
Presenting a rotated predecessor triggers reuse detection and revokes the whole token family.

This limits the blast radius of access-token theft and makes refresh-token theft detectable.

### MFA challenge as a separate short-lived credential

A password login on an MFA-enrolled account does **not** create a normal session. It creates
a persisted MFA challenge, sets a separate short-lived challenge cookie, and grants only the
`MFA_CHALLENGE` authority. The challenge cookie is scoped to `/api/v1/auth`, `HttpOnly`, and
`SameSite`.

An administrator without MFA receives an enrollment challenge instead of a session.

### CSRF applies to cookie-authenticated requests

Pure bearer-token requests are not browser-automatic and therefore are not CSRF-prone. The
`CookieCsrfRequestMatcher` requires CSRF protection for state-changing requests unless the
request carries a bearer token and **no** auth cookie. This avoids weakening CSRF protection
for refresh and MFA cookie flows.

Origin validation is a second, independent layer.

### Security headers

The API filter chain sends a restrictive baseline on every response:

- `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy`: accelerometer, camera, geolocation, gyroscope, magnetometer,
  microphone, payment, and USB disabled

`Strict-Transport-Security` is opt-in through `secureauth.security.hsts-enabled`. It is false
by default so local HTTP development is not pinned, and true in `application-prod.yml`.
Because TLS normally terminates at a reverse proxy, the header is written even when the
servlet request itself looks like HTTP; browsers ignore HSTS received over plain HTTP.

The frontend is served separately by Vite in development or a static host in deployment, so
the API CSP does not apply to its documents. The static host or reverse proxy must set the
frontend CSP. A suitable production policy is `default-src 'self'; script-src 'self';
style-src 'self'; img-src 'self' data:; connect-src 'self' https://api.example.com;
frame-ancestors 'none'; base-uri 'none'; form-action 'self'`. The `data:` image source is
required for the one-time MFA QR code. Vite's development server injects styles and uses a
WebSocket for hot reload, so a strict development CSP is intentionally not applied.

### Fail-closed revocation

When Redis cannot confirm whether an access token was revoked, the default policy denies the
request. `secureauth.security.revocation-fail-open=true` is available only as an explicit
availability trade-off. The `prod` profile rejects fail-open revocation at startup, and
rejects having both `dev` and `prod` active, so a development override cannot leak into
production.

### Trusted-proxy-aware client IPs

`ClientRequestFactory` asks `ClientIpResolver` for the client address. The resolver:

- uses `request.getRemoteAddr()` by default;
- considers `Forwarded` and `X-Forwarded-For` only when the direct peer matches
  `secureauth.security.trusted-proxies` (address or CIDR);
- follows `secureauth.security.forwarded-header-policy`: one header may be made
  authoritative, or the default `REJECT_AMBIGUOUS` uses a header only when it is the sole
  header present or both headers resolve to the same validated chain;
- falls back to the socket peer when the forwarding headers are absent, malformed, or
  ambiguous, and never trusts the rejected chain;
- walks the forwarding chain from the nearest hop towards the client and stops at the first
  address that is not itself a trusted proxy;
- rejects malformed, obfuscated, hostname, and CIDR values in forwarded headers.

This keeps rate-limit keys and audit IPs meaningful behind a reverse proxy without trusting
headers from arbitrary peers. `server.forward-headers-strategy` remains `none` so Spring
does not independently trust forwarded headers.

### Session creation, revoke-all, and role changes

`startSession` and `revokeAllSessions` acquire the same pessimistically locked identity row.
A concurrent session is therefore either visible to revoke-all's snapshot or created after
revoke-all commits; it cannot be inserted between the snapshot and the commit. MFA
enrollment, MFA disablement, and recovery-code login use this path.

Access tokens carry the role set that existed when they were issued. Refresh rotation re-reads
roles from the database, so role changes take effect when the next access token is issued.
Existing tokens retain their claims until expiry; the default access-token lifetime is ten
minutes and configuration caps it at one hour. There is no role-management endpoint yet; a
future role-change feature must revoke the affected user's sessions as part of the change.

### Audit trail

Audit writes are append-only; the repository exposes no update or delete operations. Events
record outcome, actor, client IP, user agent, correlation ID, and structured details.

Success events are transaction-aware: an event recorded inside a business transaction is
deferred until that transaction commits, so a rollback cannot leave a misleading success
record. Failure events are written immediately in an independent transaction and therefore
survive a business rollback. Audit persistence is best-effort by explicit policy: a write
failure is logged at ERROR and never changes the authentication or business outcome. There is
no outbox or guaranteed-delivery mechanism, so a success event can still be lost if the audit
store or process fails after the business commit (see `LIMITATIONS.md`).

### Health semantics

Liveness reflects only the application lifecycle state. Readiness includes `readinessState`,
`db`, and `redis`, so an instance is removed from service when either dependency is
unavailable. The standard probe paths are used:

- `/actuator/health/liveness`
- `/actuator/health/readiness`

Additional `/livez` and `/readyz` shortcuts are intentionally not enabled; the standard probe
paths are sufficient and avoid an extra public surface.

### API documentation only in development

springdoc is disabled by default. The `dev` profile enables it and registers a dedicated
security chain for `/swagger-ui/**` and `/v3/api-docs/**`. No documentation chain exists in
production, so those paths fall through to the authenticated default-deny rule.

## Request lifecycle

```text
request
  -> correlation filter (MDC + response header)
  -> origin validation (state-changing requests)
  -> Spring Security
       CORS -> CSRF -> bearer token -> MFA challenge -> authorization
  -> controller
  -> service / transaction
  -> PostgreSQL and/or Redis
  -> problem detail or JSON response
  -> audit event (transactional where applicable)
```

## Failure behaviour

| Failure | Behaviour |
| --- | --- |
| PostgreSQL unavailable at startup | Startup fails; Flyway/JPA cannot initialize |
| JWT signing key missing, non-PKCS#8, non-RSA, or below 2048 bits | Startup fails |
| Production with fail-open revocation or HSTS disabled | Startup fails |
| Redis unavailable at startup | Application can start; readiness becomes `DOWN`; revocation checks fail closed |
| Redis unavailable during a request | Access-token validation fails closed by default; rate limiting returns an error |
| MFA challenge expired or reused | `401` with `mfa_challenge_invalid` |
| Refresh token reuse | Token family revoked, `401 session_invalid`, audit event recorded |
| Disallowed Origin | `403` before controller dispatch |
| Missing CSRF token on cookie request | `403` |
| Unknown production config | Startup fails fast |

## Extension points

- `/api/v1/admin/**` is reserved for administrative endpoints. Any new endpoint inherits the
  `ROLE_ADMIN` + MFA-authenticated requirement.
- New state-changing cookie endpoints automatically inherit CSRF and Origin enforcement.
- New health contributors can be added to the readiness group explicitly.
