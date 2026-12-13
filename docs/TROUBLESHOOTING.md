# Troubleshooting

## Build and tooling

### "The JAVA_HOME environment variable is not defined correctly"

The Maven wrapper needs a JDK 21 `JAVA_HOME`.

```powershell
$env:JAVA_HOME = 'C:\Users\<user>\.jdks\jbr-21.0.8'
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
java -version
```

Java 22+ fails the Maven Enforcer rule. Java 17 also fails; the build targets 21.

### Offline build fails to resolve a dependency

`-o` requires the dependency to be in the local repository. Either:

- restore connectivity and run `.\mvnw.cmd -B -ntp clean verify` once to populate the cache,
  then return to offline mode, or
- correct the local repository path.

Do not add a plugin that requires network access to the normal verify lifecycle if offline
builds must keep working.

### Integration tests fail to start containers

The `*IT` tests use Testcontainers and need a reachable Docker engine.

```powershell
docker version
```

If Docker is unavailable, unit tests still run:

```powershell
.\mvnw.cmd -B -ntp -o test
```

Full verification requires integration tests.

### Docker Compose local stack

See [DOCKER.md](DOCKER.md) for Compose-specific setup and troubleshooting, including
unset `.env` values, backend readiness, secret-key readability, proxy 502 responses,
read-only filesystem paths, and loopback HTTP cookie behavior.

## Startup and configuration

### Startup fails with no active profile

An explicit `dev`, `test`, or `prod` profile is required. If none is active, startup fails
with a message asking you to set `SPRING_PROFILES_ACTIVE` (or `-Dspring-boot.run.profiles`).
This prevents an accidental start with base development defaults.

### `prod` rejects a development signing key

The `prod` profile rejects:

- `SECUREAUTH_JWT_PRIVATE_KEY_PATH` values under `secrets/dev`, `secrets/test`,
  `target/test-classes`, or `src/test`, and any `jwt-test-private.pem`;
- the development issuer `https://secureauth.local`;
- the development key ID `dev-2026-01`.

Use production key material and explicit production values.

### Startup fails with an unresolved placeholder

The `prod` profile requires:

- `SECUREAUTH_JWT_ISSUER`
- `SECUREAUTH_JWT_AUDIENCE`
- `SECUREAUTH_JWT_KEY_ID`
- `SECUREAUTH_JWT_PRIVATE_KEY_PATH`
- `SECUREAUTH_CORS_ALLOWED_ORIGINS`

This is intentional. Set explicit production values; development defaults are not inherited.

Example error:

```text
Could not resolve placeholder 'SECUREAUTH_JWT_ISSUER'
```

### "secureauth.crypto.totp-enc-key is required"

The TOTP encryption key and recovery-code pepper must be Base64 values that decode to exactly
32 bytes.

```powershell
openssl rand -base64 32
```

Set both:

- `SECUREAUTH_CRYPTO_TOTP_ENC_KEY`
- `SECUREAUTH_CRYPTO_RECOVERY_CODE_PEPPER`

### "must be true for a __Secure- cookie"

A cookie named with the `__Secure-` prefix must have `Secure=true`. Browsers reject
`__Secure-` cookies without `Secure`, so the application fails fast.

Fix one of:

- use `Secure=true` with HTTPS, or
- use a cookie name without the prefix for local HTTP (the dev/test profiles use `sa_rt` and
  `sa_mfa`).

### Flyway validation failure

The schema history does not match the migration files. Do not edit applied migrations.

- For a disposable development database, recreate the schema.
- For a shared environment, add a new migration instead of changing history.
- Confirm all migrations `V1`–`V7` are present.

## Database and Redis

### Readiness returns DOWN

`/actuator/health/readiness` includes PostgreSQL and Redis. Check:

```powershell
# PostgreSQL
psql "$env:SPRING_DATASOURCE_URL" -U "$env:SPRING_DATASOURCE_USERNAME" -c 'select 1'

# Redis
redis-cli -h $env:SPRING_DATA_REDIS_HOST -p $env:SPRING_DATA_REDIS_PORT ping
```

Liveness stays `UP` when dependencies are down; that is expected. Readiness should be used
for traffic routing and restart decisions should use liveness.

### Redis connection errors in logs

Lettuce logs reconnection attempts when Redis restarts. If requests fail closed with
`401`/`503`, confirm Redis is reachable and that `SECUREAUTH_SECURITY_REVOCATION_FAIL_OPEN`
is `false` (the secure default). Do not enable fail-open merely to silence errors.

## Authentication and cookies

### `401 invalid_credentials` on login

The same response is returned for:

- unknown account
- wrong password
- inactive/disabled account
- locked account
- password over 72 UTF-8 bytes
- blank or invalid email

This is intentional to prevent account enumeration. Check the audit log for the specific
internal reason, for example `password_too_long`, `unknown_account`, `account_locked`, or
`account_not_active`.

### Overlong password no longer causes `500`

Passwords are limited by BCrypt to 72 UTF-8 bytes. Requests may contain up to 72 characters,
but a multibyte password can exceed 72 bytes. SecureAuth now rejects it as
`401 invalid_credentials` before BCrypt runs. This is expected; it is not a regression.

### `403` with `mfa_required` or `mfa_enrollment_required`

This is the MFA challenge response, not an authorization failure:

- `mfa_required`: the account has MFA; call `/api/v1/auth/mfa/verify` or
  `/api/v1/auth/mfa/recovery` with the `sa_mfa` cookie.
- `mfa_enrollment_required`: an administrator must enroll MFA before receiving a session.
  Call `/api/v1/auth/mfa/enroll` and `/api/v1/auth/mfa/enroll/confirm`.

The response includes `methods` and `expiresAt`.

### Refresh returns `401 session_invalid`

Possible causes:

- missing refresh cookie
- expired refresh token or family
- token already rotated outside the grace window
- token reuse detected (the whole family is revoked)
- logout already revoked the session

Log in again. Reuse detection is intentional.

### Refresh returns `403 mfa_required`

The session exists but is not MFA-authenticated. Complete the MFA challenge; refresh cannot
upgrade a password-only session.

### `403` on a state-changing request

Check both layers:

1. CSRF: fetch `GET /api/v1/auth/csrf`, then send the `XSRF-TOKEN` cookie value in the
   `X-XSRF-TOKEN` header.
2. Origin: the `Origin` (or `Referer`) must exactly match an allowed CORS origin, including
   scheme and port.

A request with an auth cookie but no `Origin`/`Referer` is rejected.

### Cookie is rejected by the browser

- `__Secure-` cookies require `Secure` and HTTPS.
- `SameSite=None` requires `Secure`; configuration rejects the unsafe combination.
- The refresh and MFA cookies are scoped to `/api/v1/auth`. A request to another path will
  not send them.
- Cross-site frontends need an allowed origin and an appropriate SameSite policy; the
  default is `Strict`.

### `401` on `/me` even though login succeeded

`/me` requires `Authorization: Bearer <accessToken>`. The refresh cookie alone is not enough.
Check that the token has not expired and that the session has not been revoked by logout or
refresh reuse detection.

### `429` responses

A Redis rate-limit bucket was exceeded. The response includes a `Retry-After` header. Review:

- `SECUREAUTH_RATE_LIMIT_*_LIMIT`
- `SECUREAUTH_RATE_LIMIT_*_WINDOW`

Do not raise limits blindly; investigate the source first. In tests, limits are raised to
1000 in `application-test.yml`.

## Reverse proxy and client IPs

### All clients appear as the proxy address

If `secureauth.security.trusted-proxies` is empty, SecureAuth intentionally uses the socket
peer address and ignores `Forwarded` and `X-Forwarded-For`. Configure only the proxies you
control:

```powershell
$env:SECUREAUTH_SECURITY_TRUSTED_PROXIES = '10.0.0.0/8,192.0.2.10'
$env:SECUREAUTH_SECURITY_FORWARDED_HEADER_POLICY = 'REJECT_AMBIGUOUS'
```

Ensure the proxy overwrites the client address in the selected header and strips or
overwrites the other header. Do not configure `0.0.0.0/0` or trust client-supplied headers
indiscriminately. With the default `REJECT_AMBIGUOUS` policy, a conflicting pair of headers
falls back to the socket peer.

### A spoofed `X-Forwarded-For` changed the rate-limit bucket

Forwarded headers are ignored when the direct peer is untrusted. If a spoofed value is
accepted, the peer is inside a configured trusted range. Tighten the trusted-proxy list and
ensure the proxy overwrites or strips both forwarding headers. If both headers are present
with conflicting values, the default policy attributes the request to the socket peer.

### A `Forwarded` header changed the rate-limit bucket

Check `secureauth.security.forwarded-header-policy`. If the proxy maintains only
`X-Forwarded-For`, set the policy to `X_FORWARDED_FOR` so a client-supplied `Forwarded`
header cannot affect resolution. Alternatively, keep `REJECT_AMBIGUOUS` and make the proxy
strip both headers.

## API documentation

### `/swagger-ui/index.html` returns `401`

springdoc is enabled only in the `dev` profile, and documentation paths are public only when
that profile is active. Outside `dev`, the paths fall through to the authenticated default
policy. Start with:

```powershell
.\mvnw.cmd -B -ntp spring-boot:run "-Dspring-boot.run.profiles=dev"
```

### `/v3/api-docs` is empty or missing

Confirm both springdoc settings are enabled:

```yaml
springdoc:
  api-docs:
    enabled: true
  swagger-ui:
    enabled: true
```

The `dev` profile sets these. Production leaves them disabled by design.

## Logging and correlation

### Requests cannot be correlated

Send `X-Request-Id`. SecureAuth validates it, echoes it in the response, stores it in audit
events, and exposes it in the MDC as `correlationId`.

For JSON logs in Spring Boot 3.5:

```powershell
$env:LOGGING_STRUCTURED_FORMAT_CONSOLE = 'ecs'
```

Do not log raw credentials or tokens when adding diagnostics.

## Security operations

### No dependency vulnerability report is produced

The offline build intentionally does not run OWASP Dependency-Check or an SBOM generator.
Adding such a plugin can break offline verification. Run dependency scanning in a
network-enabled CI job and archive the report there.

### Audit rows need retention or cleanup

There is no automatic retention job. Define retention and archival at the database/operations
layer, subject to your compliance requirements. Do not delete audit rows casually.

### MFA secret rotation is not implemented

TOTP secrets are encrypted with the configured key ID, but there is no re-encryption or
rotation workflow. Rotating the key requires a planned migration. See
[LIMITATIONS.md](LIMITATIONS.md).
