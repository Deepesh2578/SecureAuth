# Limitations and residual risks

SecureAuth is hardened portfolio code. It is **not** production-ready and has **not** been
security-certified. The items below are known gaps, not an exhaustive list.

## Intentionally out of scope

- Email verification
- Password reset / forgotten-password flow
- Administrative user-management endpoints (`/api/v1/admin/**` is only reserved and protected)
- OAuth 2.0 / OpenID Connect federation
- Social login
- WebAuthn / passkeys
- Device/session management UI
- Multi-tenancy

## Security and assurance gaps

- No independent penetration test, red-team exercise, or formal security review.
- No automated dependency vulnerability scan or SBOM in the offline build. Use a
  network-enabled CI job for OWASP Dependency-Check or an equivalent scanner.
- No container image vulnerability scan or SBOM. The Phase 12 Docker Compose stack is a
  local demonstration and has not been scanned, signed, or independently reviewed.
- No formal compliance mapping (SOC 2, ISO 27001, PCI DSS, GDPR, etc.).
- No fuzzing or property-based testing of parsers and token handling.
- No load or soak testing; rate-limit and connection-pool behaviour at scale is unverified.
- Audit delivery is best-effort, not guaranteed. Success events are written after the business
  transaction commits, in an independent transaction. If the audit store or process fails
  between the commit and the audit write, the operation succeeds without a success record.
  There is no transactional outbox; operators must monitor audit write errors.

## Operational gaps

- No automatic cleanup or retention for expired refresh tokens, token families, MFA
  challenges, or audit events. These grow until an operator archives or deletes them.
- No scheduled key rotation. TOTP secrets are stored with a key ID, but there is no
  re-encryption workflow for rotating the encryption key.
- Access tokens are verified with one RSA key. A `kid` is emitted and required, but there is
  no multi-key verification ring, so rotating the signing key invalidates outstanding access
  tokens unless the rotation is coordinated with their short lifetime. Development key
  material under `secrets/dev/` is local-only and must never be used in production;
  `application-prod.yml` requires explicit JWT settings.
- No built-in secrets manager integration. Keys are read from environment variables or files
  provided by the deployment. Private-key file permissions and secret-store access are the
  deployment's responsibility.
- No built-in TLS. Terminate TLS in front of the service.
- No built-in WAF, DDoS protection, or network policy.
- No distributed tracing backend or metrics dashboards. Correlation IDs and structured logs
  provide the building blocks.
- No automatic failover or leader election. The service is stateless, but PostgreSQL and
  Redis availability determine readiness.

## Functional gaps

- Account recovery depends on MFA recovery codes. There is no email-based recovery.
- Recovery codes are shown once; losing them requires an administrator or a future support
  process.
- No email change, display-name change, or account deletion endpoint.
- No pagination or administrative view over audit events.
- No refresh-token/session listing or per-device revocation.
- No TOTP re-enrollment without disabling MFA first.
- No support for multiple MFA factors (only TOTP and recovery codes).
- No step-up authentication for arbitrary future operations beyond the implemented MFA
  management re-authentication.

## Deployment assumptions

- A reverse proxy that appends forwarded addresses must be configured explicitly in
  `secureauth.security.trusted-proxies`. A missing or overly broad list weakens IP-based rate
  limiting and audit accuracy. The proxy must overwrite or strip both `Forwarded` and
  `X-Forwarded-For`; select the authoritative header with
  `secureauth.security.forwarded-header-policy`. The default rejects a conflicting
  combination and uses the socket peer.
- An explicit `dev`, `test`, or `prod` profile is required at startup. The `prod` profile
  rejects development signing-key paths, the development issuer, and the development key ID.
- CORS origins must be exact, including scheme and port. A permissive origin list weakens
  Origin/CSRF defence-in-depth.
- The API sends security headers, but the frontend static host or reverse proxy must send its
  own CSP and must not strip the API headers. Enable HSTS only when the public hostname is
  HTTPS and all relevant subdomains are ready; the `prod` profile enables it and rejects
  startup when it is disabled.
- The local Docker Compose stack uses HTTP on loopback and `.env`-provided demonstration
  secrets. It is not a TLS or production secret-management configuration. Production must
  terminate TLS in front of the proxy and use a real secret store. See [DOCKER.md](DOCKER.md).
- The Compose stack is a single-host demonstration. It has no image scanning, image signing,
  SBOM, resource limits, backup automation, or multi-node availability.
- Docker Compose (non-Swarm) ignores `uid`/`gid`/`mode` for file-backed secrets and
  bind-mounts the host file. On Docker Desktop for Windows the mount appears as `0777`
  `root:root` even though it is read-only. The backend reads it as non-root, and the key is
  excluded from every image, but production must use an orchestrator secret or secret
  manager with an explicit restricted mode owned by the runtime UID.
- In the local port-published Compose setup, nginx observes the Docker `edge` gateway as the
  request peer, so all local clients share one resolved IP. Per-IP rate limiting is
  therefore coarse locally. A production edge must preserve client addresses (for example
  PROXY protocol or a trusted `real_ip` configuration) if per-client attribution is needed.
- Redis is treated as trusted infrastructure. An attacker with Redis access can disrupt rate
  limiting and revocation.
- PostgreSQL is the source of truth and must be protected, backed up, and access-controlled.
- Audit integrity depends on database permissions preventing updates and deletes.

## Known trade-offs

- Revocation fails closed by default, so a Redis outage can make valid access tokens fail.
  This is deliberate; fail-open is available only as an explicit availability trade-off.
- Revocation is checked per request, adding a Redis round trip to authenticated traffic.
- Temporary account lockout is a deliberate brute-force control and creates a denial-of-service
  trade-off: an attacker who knows an email can lock that account for the configured window.
  The duration is bounded and configurable; high-risk deployments should pair it with upstream
  abuse protection or a support-assisted unlock process.
- Role changes take effect on the next access token (default ten minutes, capped at one hour)
  or on session revocation. There is no per-request role revalidation.
- Revoke-all serializes with session creation on the identity row. A login request that
  started before an MFA state change may still finish using the authentication state it read;
  the window is bounded by that request's duration.
- Rate limiting is approximate and shared-state dependent; it is not a substitute for
  upstream abuse protection.
- The reuse grace window tolerates concurrent refresh requests but creates a short period in
  which a rotated token can still succeed.
- The correlation ID is client-supplied but validated and bounded; it is not cryptographically
  authenticated.
- Readiness includes PostgreSQL and Redis, so a dependency outage removes instances from
  traffic even if the process itself is healthy. This is intentional.

## Claims

Do not describe this project as production-ready, secure by default for all environments, or
certified. Describe it as a hardened portfolio implementation with documented controls,
regression tests, and known limitations.
