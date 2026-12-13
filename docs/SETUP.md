# Setup and operations

## Prerequisites

| Component | Version | Notes |
| --- | --- | --- |
| JDK | 21 | Build enforces `[21,22)` |
| Maven | 3.9+ | Use the included wrapper |
| PostgreSQL | 17 | Schema managed by Flyway |
| Redis | 7 | Rate limits and token revocation |
| Docker | Any recent engine | Required for integration tests (Testcontainers) and optional for the local Compose demonstration |

The application can run as a plain Spring Boot process or as the local Docker Compose
demonstration described in [DOCKER.md](DOCKER.md). The Compose stack is a local
demonstration, not a production deployment, and does not terminate TLS.

## Windows workspace and build

This repository is intended to live on `E:` for the portfolio build:

```powershell
Set-Location E:\SecureAuth
$env:JAVA_HOME = 'C:\Users\<user>\.jdks\jbr-21.0.8'
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"

.\mvnw.cmd -B -ntp -o clean verify
```

- Maven local repository: `E:\dev\m2repo` (configured in the wrapper/settings used for this
  workspace).
- Temporary files: `E:\dev\tmp`.
- Build output: `E:\SecureAuth\target`.
- Offline mode (`-o`) requires all dependencies to be present in the local repository.

If `JAVA_HOME` is not set, the wrapper exits with "The JAVA_HOME environment variable is not
defined correctly".

## Database

Create a database and role:

```sql
CREATE ROLE secureauth LOGIN PASSWORD 'replace-me';
CREATE DATABASE secureauth OWNER secureauth;
```

Flyway applies migrations `V1` through `V7` automatically at startup. Hibernate runs in
`validate` mode; it never creates or alters the schema.

## Redis

Redis is used for:

- login, registration, MFA, recovery, and refresh rate limits
- revoked access-token IDs

Keys include TTLs. If Redis is unavailable:

- readiness reports `DOWN`;
- revocation checks fail closed by default;
- rate-limited endpoints may return an error rather than allowing traffic.

## Required environment variables

### Core

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `SPRING_DATASOURCE_URL` | Yes in practice | `jdbc:postgresql://localhost:5432/secureauth` | JDBC URL |
| `SPRING_DATASOURCE_USERNAME` | Yes in practice | `secureauth` | Database user |
| `SPRING_DATASOURCE_PASSWORD` | Yes in practice | empty | Database password |
| `SPRING_DATA_REDIS_HOST` | Yes in practice | `localhost` | Redis host |
| `SPRING_DATA_REDIS_PORT` | Yes in practice | `6379` | Redis port |
| `SPRING_DATA_REDIS_PASSWORD` | If used | empty | Redis password |
| `SERVER_PORT` | No | `8080` | HTTP port |

### JWT

| Variable | Required in prod | Default (non-prod) | Purpose |
| --- | --- | --- | --- |
| `SECUREAUTH_JWT_ISSUER` | **Yes** | `https://secureauth.local` | `iss` claim |
| `SECUREAUTH_JWT_AUDIENCE` | **Yes** | `secureauth-api` | `aud` claim |
| `SECUREAUTH_JWT_KEY_ID` | **Yes** | `dev-2026-01` | `kid` header |
| `SECUREAUTH_JWT_PRIVATE_KEY_PATH` | **Yes** | `./secrets/dev/jwt-private.pem` | RS256 private key |
| `SECUREAUTH_JWT_ACCESS_TOKEN_TTL` | No | `10m` | Access-token lifetime |
| `SECUREAUTH_JWT_CLOCK_SKEW` | No | `30s` | Accepted clock skew |

The `prod` profile defines these as required placeholders with no fallback. Startup fails if
they are missing. Development defaults and development key material are not inherited.

### Cryptography

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `SECUREAUTH_CRYPTO_TOTP_ENC_KEY` | **Yes** | empty (startup fails) | Base64 32-byte AES-256 key for TOTP secrets |
| `SECUREAUTH_CRYPTO_TOTP_ENC_KEY_ID` | Yes | `dev-v1` | Key identifier stored with ciphertext |
| `SECUREAUTH_CRYPTO_RECOVERY_CODE_PEPPER` | **Yes** | empty (startup fails) | Base64 32-byte pepper for recovery hashes |

Generate keys with:

```powershell
openssl rand -base64 32
```

Do not commit generated keys. Do not reuse dev keys in production.

### Authentication and cookies

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECUREAUTH_AUTH_REFRESH_TOKEN_TTL` | `30d` | Refresh-token lifetime |
| `SECUREAUTH_AUTH_REFRESH_FAMILY_MAX_LIFETIME` | `90d` | Absolute family lifetime |
| `SECUREAUTH_AUTH_REFRESH_REUSE_GRACE` | `10s` | Rotation grace window |
| `SECUREAUTH_AUTH_BCRYPT_STRENGTH` | `12` | BCrypt cost |
| `SECUREAUTH_AUTH_PASSWORD_MIN_LENGTH` | `12` | Password policy |
| `SECUREAUTH_AUTH_PASSWORD_MAX_LENGTH` | `64` | Password policy |
| `SECUREAUTH_AUTH_FAILED_LOGIN_MAX_ATTEMPTS` | `5` | Lockout threshold |
| `SECUREAUTH_AUTH_FAILED_LOGIN_LOCK_DURATION` | `15m` | Lockout duration |
| `SECUREAUTH_AUTH_REFRESH_COOKIE_NAME` | `__Secure-sa_rt` | Refresh cookie name |
| `SECUREAUTH_AUTH_REFRESH_COOKIE_SECURE` | `true` | `Secure` flag |
| `SECUREAUTH_AUTH_REFRESH_COOKIE_SAME_SITE` | `Strict` | `SameSite` attribute |
| `SECUREAUTH_AUTH_REFRESH_COOKIE_PATH` | `/api/v1/auth` | Cookie path |

### MFA

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECUREAUTH_MFA_ISSUER` | `SecureAuth` | TOTP issuer label |
| `SECUREAUTH_MFA_DIGITS` | `6` | TOTP digits |
| `SECUREAUTH_MFA_PERIOD_SECONDS` | `30` | TOTP step |
| `SECUREAUTH_MFA_WINDOW` | `1` | Accepted adjacent steps |
| `SECUREAUTH_MFA_PENDING_TTL` | `15m` | Enrollment window |
| `SECUREAUTH_MFA_CHALLENGE_TTL` | `5m` | Login challenge lifetime |
| `SECUREAUTH_MFA_MAX_ATTEMPTS` | `5` | Challenge attempts |
| `SECUREAUTH_MFA_RECOVERY_CODE_COUNT` | `10` | Recovery codes per set |
| `SECUREAUTH_MFA_LOCK_DURATION` | `15m` | Factor lock duration |
| `SECUREAUTH_MFA_COOKIE_NAME` | `__Secure-sa_mfa` | Challenge cookie name |
| `SECUREAUTH_MFA_COOKIE_SECURE` | `true` | `Secure` flag |
| `SECUREAUTH_MFA_COOKIE_SAME_SITE` | `Strict` | `SameSite` attribute |
| `SECUREAUTH_MFA_COOKIE_PATH` | `/api/v1/auth` | Cookie path |

### CORS and security

| Variable | Required in prod | Default | Purpose |
| --- | --- | --- | --- |
| `SECUREAUTH_CORS_ALLOWED_ORIGINS` | **Yes** | `http://localhost:3000` | Exact origins, comma-separated |
| `SECUREAUTH_SECURITY_REVOCATION_FAIL_OPEN` | No | `false` | Fail-open only if explicitly chosen; rejected in `prod` |
| `SECUREAUTH_SECURITY_TRUSTED_PROXIES` | No | empty | Proxy addresses/CIDRs, comma-separated |
| `SECUREAUTH_SECURITY_FORWARDED_HEADER_POLICY` | No | `REJECT_AMBIGUOUS` | Authoritative header: `REJECT_AMBIGUOUS`, `X_FORWARDED_FOR`, or `FORWARDED` |
| `SECUREAUTH_SECURITY_HSTS_ENABLED` | No | `false` | HSTS header; `prod` sets and requires `true` |

### Rate limits

Each bucket accepts `SECUREAUTH_RATE_LIMIT_*_LIMIT` and `..._WINDOW`:

| Bucket | Default limit | Default window |
| --- | --- | --- |
| `LOGIN_IP` | 20 | 1m |
| `LOGIN_ACCOUNT` | 5 | 1m |
| `REGISTER_IP` | 5 | 1h |
| `MFA_CHALLENGE_IP` | 60 | 1m |
| `MFA_TICKET` | 5 | 5m |
| `MFA_ENROLL_USER` | 5 | 1h |
| `MFA_MANAGE_USER` | 10 | 1h |
| `RECOVERY_USER` | 5 | 1h |
| `REFRESH_SESSION` | 30 | 1m |

## Local development

Use the `dev` profile:

```powershell
.\mvnw.cmd -B -ntp spring-boot:run "-Dspring-boot.run.profiles=dev"
```

The dev profile:

- uses non-secure cookies named `sa_rt` and `sa_mfa` for `http://localhost`;
- allows `http://localhost:3000` and `http://localhost:5173`;
- enables springdoc;
- raises application logging to `DEBUG`.

Swagger UI is available at `http://localhost:8080/swagger-ui/index.html`; the raw document is
at `http://localhost:8080/v3/api-docs`. These paths are public only while the `dev` profile is
active. Outside `dev`, springdoc is disabled and the paths are not public.

## Containerized local deployment

The repository includes a four-service Docker Compose stack (SPA proxy, backend,
PostgreSQL, Redis). It activates the `prod` profile, uses a locally generated demonstration
signing key rather than the development key, and publishes only a loopback proxy port.

See [DOCKER.md](DOCKER.md) for setup, secret permissions, health checks, the trusted-proxy
contract, read-only/capability settings, troubleshooting, teardown, and the explicit
local-demonstration-versus-production distinction. The local stack uses HTTP, not TLS, and
is not a production deployment.

## Production startup

```powershell
$env:SPRING_PROFILES_ACTIVE = 'prod'
$env:SPRING_DATASOURCE_URL = 'jdbc:postgresql://db.internal:5432/secureauth'
$env:SPRING_DATASOURCE_USERNAME = 'secureauth'
$env:SPRING_DATASOURCE_PASSWORD = '<secret>'
$env:SPRING_DATA_REDIS_HOST = 'redis.internal'
$env:SPRING_DATA_REDIS_PORT = '6379'

$env:SECUREAUTH_JWT_ISSUER = 'https://auth.example.com'
$env:SECUREAUTH_JWT_AUDIENCE = 'secureauth-api'
$env:SECUREAUTH_JWT_KEY_ID = 'prod-2026-01'
$env:SECUREAUTH_JWT_PRIVATE_KEY_PATH = 'D:\secrets\jwt-private.pem'
$env:SECUREAUTH_CORS_ALLOWED_ORIGINS = 'https://app.example.com'
$env:SECUREAUTH_CRYPTO_TOTP_ENC_KEY = '<base64 32-byte key>'
$env:SECUREAUTH_CRYPTO_TOTP_ENC_KEY_ID = 'prod-v1'
$env:SECUREAUTH_CRYPTO_RECOVERY_CODE_PEPPER = '<base64 32-byte pepper>'

java -jar target/secureauth-0.1.0-SNAPSHOT.jar
```

Production behaviour:

- An explicit `dev`, `test`, or `prod` profile is required; startup fails if none is active.
- `prod` cannot be combined with `dev` or `test`.
- `prod` rejects the development issuer, development key ID, and development/test key paths.
- `Secure` cookies with the `__Secure-` prefix.
- Revocation fails closed; startup rejects fail-open revocation.
- HSTS is enabled; startup rejects production without it.
- The API sends CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and
  `Permissions-Policy`.
- springdoc disabled.
- JWT and CORS values required; startup fails otherwise.
- Mixing the `dev` and `prod` profiles fails startup.
- `/api/v1/admin/**` requires `ROLE_ADMIN` and an MFA-authenticated token.

TLS termination, secrets storage, host hardening, firewalling, and database/Redis network
policy are deployment responsibilities. Configure the frontend static host or reverse proxy
with its own CSP; the API CSP does not govern the SPA document. Do not strip the API security
headers at the proxy.

## Reverse proxy and trusted proxies

By default, SecureAuth uses the direct socket peer address and ignores forwarded headers
(`server.forward-headers-strategy: none`).

If a reverse proxy or load balancer is deployed, list only its addresses/CIDRs:

```powershell
$env:SECUREAUTH_SECURITY_TRUSTED_PROXIES = '10.0.0.0/8,192.0.2.10,2001:db8:ffff::/48'
```

The proxy should append the observed client address to the header selected by
`secureauth.security.forwarded-header-policy`:

| Policy | Authoritative header | Behaviour |
| --- | --- | --- |
| `REJECT_AMBIGUOUS` (default) | either, only when unambiguous | Uses the header when it is the sole forwarding header, or when both headers resolve to the same validated chain. Otherwise uses the socket peer. |
| `X_FORWARDED_FOR` | `X-Forwarded-For` | Ignores `Forwarded`, even when present. |
| `FORWARDED` | `Forwarded` | Ignores `X-Forwarded-For`, even when present. |

Configure the proxy to **overwrite or strip both** `Forwarded` and `X-Forwarded-For`.
Never pass a client-supplied forwarding value through unchanged. A proxy that sanitizes only
one header can otherwise make the other header ambiguous or spoofable.

SecureAuth then:

- trusts a header only when the direct peer is in the configured trusted-proxy list;
- walks the chain from the nearest hop and returns the first untrusted address;
- falls back to the socket peer if the selected header is missing, malformed, over 8192
  bytes, or has more than 20 hops;
- falls back to the socket peer if both headers are present and conflict or cannot both be
  validated under `REJECT_AMBIGUOUS`;
- rejects hostnames, obfuscated identifiers, and CIDR values in forwarded headers.

Do **not** configure broad ranges you do not control. A client connecting from inside a
trusted range can influence the reported chain by design.

## Health and readiness

| Endpoint | Depends on | Use |
| --- | --- | --- |
| `/actuator/health/liveness` | Application lifecycle only | Restart decisions |
| `/actuator/health/readiness` | Lifecycle + PostgreSQL + Redis | Traffic routing |
| `/actuator/info` | None | Build metadata |

Details are hidden (`show-details: never`). Health endpoints are public and are permitted by
the security chain. Additional `/livez` and `/readyz` aliases are not enabled.

## Logging and correlation

Send an `X-Request-Id` header (1–64 characters, `[A-Za-z0-9._-]`) to correlate a request.
SecureAuth echoes the accepted value or a generated UUID, stores it in audit events, and puts
it in the SLF4J MDC as `correlationId`.

Spring Boot 3.5 structured logging can be enabled without code changes:

```powershell
$env:LOGGING_STRUCTURED_FORMAT_CONSOLE = 'ecs'
```

or

```powershell
$env:LOGGING_STRUCTURED_FORMAT_CONSOLE = 'logstash'
```

The human-readable console format remains the default. The correlation ID is available to
custom log patterns through `%X{correlationId}`.

## Build and test

```powershell
.\mvnw.cmd -B -ntp -o clean verify
```

- Unit tests: Surefire, `*Test.java`.
- Integration tests: Failsafe, `*IT.java`, Testcontainers with PostgreSQL and Redis.
- A Docker engine must be running for integration tests.

The final executable jar is written to `target/secureauth-0.1.0-SNAPSHOT.jar`.

## Operational checklist

- [ ] PostgreSQL and Redis reachable and monitored.
- [ ] Flyway migration status verified.
- [ ] Production JWT and CORS variables set; no dev defaults.
- [ ] Crypto keys generated, stored, and backed up outside source control.
- [ ] TLS terminated in front of the service.
- [ ] Trusted proxy list restricted to managed proxies.
- [ ] CORS origins are exact HTTPS origins.
- [ ] Readiness and liveness probes configured.
- [ ] Log collection includes `correlationId`.
- [ ] Audit retention and database permissions defined.
- [ ] Dependency vulnerability scanning run in a network-enabled CI job.
