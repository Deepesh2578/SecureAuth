# SecureAuth

SecureAuth is a portfolio-grade authentication and authorization service built with
Java 21, Spring Boot 3.5.16, and Spring Security 6.5.11.

It implements password authentication, short-lived RS256 access tokens, rotating refresh
cookies, TOTP multi-factor authentication with recovery codes, mandatory MFA for
administrators, CSRF/Origin protection, Redis-backed rate limiting and token revocation,
and append-only audit logging. A React + TypeScript frontend in
[`frontend/`](frontend/README.md) exposes the complete authentication and MFA experience.

> **Status:** hardened portfolio code. This project is **not** production-ready and has
> **not** been security-certified. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Features

- Email/password registration with generic duplicate-account responses and password policy
  enforcement.
- Password login with per-IP and per-account rate limits and temporary account lockout.
- Stateless JWT access tokens (RS256, issuer/audience/key-id validation, clock skew).
- Rotating refresh tokens in an `HttpOnly`, `SameSite` cookie, with reuse detection and
  session-family revocation.
- TOTP enrollment, confirmation, replay prevention, and AES-GCM encrypted secrets.
- Single-use recovery codes hashed with a pepper.
- MFA login challenges, per-ticket verification limits, and re-authentication for
  sensitive MFA management operations.
- Hard administrator MFA enforcement.
- CSRF tokens for cookie-authenticated state-changing requests plus Origin/Referer
  validation.
- Redis-backed access-token revocation with fail-closed behaviour by default.
- Append-only audit events with client IP, user agent, and request correlation ID.
- Trusted-proxy-aware client IP resolution (forwarded headers are ignored unless the
  direct peer is an explicitly trusted proxy; one header can be selected explicitly, and
  conflicting headers fall back to the socket peer).
- Liveness and dependency-aware readiness probes.
- OpenAPI/Swagger UI available only in the `dev` profile.

## Technology

| Area | Choice |
| --- | --- |
| Runtime | Java 21 |
| Framework | Spring Boot 3.5.16 |
| Security | Spring Security 6.5.11 |
| Persistence | PostgreSQL 17, Spring Data JPA, Flyway |
| Cache / rate limits / revocation | Redis 7 |
| Tokens | JJWT 0.13.0 (RS256) |
| MFA | `otp-java` 2.2.0, ZXing QR codes |
| API docs | springdoc-openapi 2.10.1 |
| Frontend | React 19, TypeScript 5.9, Vite 7, Tailwind CSS 4, React Router 7, Axios |
| Frontend tests | Vitest 4, Testing Library, jsdom |
| Tests | JUnit 5, Mockito, MockMvc, Testcontainers |

## Quick start

Prerequisites:

- JDK 21
- Maven 3.9+ (the wrapper is included)
- PostgreSQL 17
- Redis 7

Create the database and a user, then start the service with the `dev` profile:

```powershell
Set-Location E:\SecureAuth
$env:JAVA_HOME = 'C:\path\to\jdk-21'
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"

$env:SPRING_DATASOURCE_URL = 'jdbc:postgresql://localhost:5432/secureauth'
$env:SPRING_DATASOURCE_USERNAME = 'secureauth'
$env:SPRING_DATASOURCE_PASSWORD = 'replace-me'
$env:SPRING_DATA_REDIS_HOST = 'localhost'
$env:SPRING_DATA_REDIS_PORT = '6379'
$env:SECUREAUTH_CRYPTO_TOTP_ENC_KEY = '<base64 32-byte key>'
$env:SECUREAUTH_CRYPTO_RECOVERY_CODE_PEPPER = '<base64 32-byte pepper>'

.\mvnw.cmd -B -ntp spring-boot:run "-Dspring-boot.run.profiles=dev"
```

Flyway creates the schema at startup. The dev profile uses non-secure local cookies and
enables Swagger UI at `http://localhost:8080/swagger-ui/index.html` and the API document at
`http://localhost:8080/v3/api-docs`.

For full configuration, production startup, reverse proxy setup, and key generation, see
[docs/SETUP.md](docs/SETUP.md).

### Docker Compose local demonstration

A four-service Compose stack is available for local demonstration: an unprivileged nginx
proxy serving the SPA and forwarding `/api/`, the Spring Boot backend with the `prod`
profile, PostgreSQL, and Redis. Only the proxy publishes a loopback-bound port.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\generate-local-docker-secrets.ps1
docker compose config --quiet
docker compose build
docker compose up -d --wait
```

Open `http://localhost:8080`. The stack uses local demonstration secrets, has no TLS, and
is **not** production-ready. Setup, secret permissions, health checks, troubleshooting,
teardown, and the local-versus-production distinction are documented in
[docs/DOCKER.md](docs/DOCKER.md).

### Frontend

With the backend running on `http://localhost:8080`:

```powershell
Set-Location E:\SecureAuth\frontend
npm install
Copy-Item .env.example .env.local
npm run dev
```

Open `http://localhost:5173`. The development backend CORS allow-list already includes this
origin. Set `VITE_API_BASE_URL` only if the API lives elsewhere, and configure the backend's
`SECUREAUTH_CORS_ALLOWED_ORIGINS` to match.

```powershell
npm test           # Vitest unit/component tests
npm run build      # typecheck + production build in frontend/dist
```

Frontend setup, auth-flow design, API mapping, and limitations are documented in
[frontend/README.md](frontend/README.md).

## Build and verify

```powershell
Set-Location E:\SecureAuth
$env:JAVA_HOME = 'C:\path\to\jdk-21'
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"

.\mvnw.cmd -B -ntp -o clean verify
```

The integration tests use Testcontainers, so a working Docker engine is required for the
full build. The application can also be run as a local Docker Compose demonstration; see
[docs/DOCKER.md](docs/DOCKER.md). Docker is optional for the plain-host runtime.

## API summary

All endpoints are under `/api/v1/auth`.

| Method | Path | Authentication | Purpose |
| --- | --- | --- | --- |
| GET | `/csrf` | Public | Issue a CSRF token and readable `XSRF-TOKEN` cookie |
| POST | `/register` | Public | Register an account (generic response) |
| POST | `/login` | Public | Password login, returns tokens or an MFA challenge |
| POST | `/refresh` | Refresh cookie | Rotate the refresh session |
| POST | `/logout` | Refresh cookie / bearer | Revoke the session and clear cookies |
| GET | `/me` | Access token | Return current session claims |
| POST | `/mfa/verify` | MFA challenge cookie | Verify a TOTP code |
| POST | `/mfa/recovery` | MFA challenge cookie | Redeem a recovery code |
| POST | `/mfa/enroll` | Enrollment challenge or bearer | Start TOTP enrollment |
| POST | `/mfa/enroll/confirm` | Enrollment challenge or bearer | Confirm enrollment |
| GET | `/mfa` | Access token | MFA status |
| POST | `/mfa/disable` | MFA-authenticated bearer | Disable MFA after re-authentication |
| POST | `/mfa/recovery-codes/regenerate` | MFA-authenticated bearer | Regenerate recovery codes |

`/api/v1/admin/**` is reserved and protected by `ROLE_ADMIN` plus an MFA-authenticated
access token. No admin business endpoints are implemented yet.

Health endpoints:

- `GET /actuator/health/liveness` – process/lifecycle only.
- `GET /actuator/health/readiness` – lifecycle, PostgreSQL, and Redis.
- `GET /actuator/info`

## Configuration

Configuration is bound from `application.yml`, `application-dev.yml`, and
`application-prod.yml`, with environment variable overrides. See
[docs/SETUP.md](docs/SETUP.md) for the complete variable list.

Production **requires** explicit values for:

- `SECUREAUTH_JWT_ISSUER`
- `SECUREAUTH_JWT_AUDIENCE`
- `SECUREAUTH_JWT_KEY_ID`
- `SECUREAUTH_JWT_PRIVATE_KEY_PATH`
- `SECUREAUTH_CORS_ALLOWED_ORIGINS`

The service fails fast if they are missing. Development defaults and development key
material are never inherited by the `prod` profile.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Authentication flows](docs/AUTH_FLOWS.md)
- [Setup and operations](docs/SETUP.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Frontend setup and integration](frontend/README.md)
- [Limitations and residual risks](docs/LIMITATIONS.md)
- [Phase 7 hardening record](docs/SECURITY_HARDENING.md)

## Project layout

```text
frontend/             React + TypeScript single-page application
├── src/api/          Axios client, CSRF/refresh handling, typed endpoints
├── src/auth/         auth provider, guards, secure challenge metadata
├── src/components/   layout, forms, alerts, recovery-code UI
├── src/lib/          validation, formatting, countdown, single-flight
├── src/pages/        login, register, MFA, dashboard, profile, security, admin
└── dist/             production build output (git-ignored)

src/main/java/com/secureauth
├── admin/            reserved admin area
├── audit/            append-only audit events
├── auth/             registration, login, refresh, logout, rate limits
├── common/           client request metadata, IP resolution, helpers
├── config/           configuration properties and OpenAPI metadata
├── exception/        API problem mapping
├── infrastructure/   Redis rate limiter
├── mfa/              TOTP, recovery codes, challenges, management
├── role/             roles and role assignments
├── security/         JWT, revocation, security filter chain
├── session/          reserved session area
├── token/            refresh token and cookie services
└── user/             user aggregate
```

## Security disclaimer

This repository demonstrates secure design patterns and defensive testing. It is not a
substitute for an independent security review, penetration test, dependency scanning
programme, or operational hardening. Do not describe it as production-ready or certified.
