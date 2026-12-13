# Phase 7 security hardening record

This document records the Phase 7 review and the changes made. It is a code-quality and
hardening record, not a security certification.

## Review scope

Read-only review of:

- dependency and plugin configuration
- `SecurityConfig` and the security filters
- authentication, refresh, and MFA services and controllers
- repositories, entities, and Flyway migrations
- exception handling and problem responses
- rate limiting and revocation
- audit logging and request correlation
- OpenAPI setup
- unit and integration tests
- configuration and profiles

## Result summary

- **No Critical or High severity issue was confirmed.**
- No authentication or authorization bypass was found.
- Findings were Medium/Low hardening, configuration, observability, or documentation gaps.
- All confirmed findings were fixed with regression tests.
- No framework or dependency upgrade was required.

## Findings and fixes

### Medium 1 — overlong multibyte passwords could produce HTTP 500

**Problem.** Request validation limited passwords to 72 *characters*, but BCrypt limits input
to 72 *UTF-8 bytes*. A password of 40 `ä` characters (80 bytes) passed validation and reached
BCrypt.

- Login: the overlong branch called `performDummyMatch` with the oversized value.
- MFA re-authentication: `requirePassword` could call BCrypt with the oversized value.

**Fix.**

- `AuthenticationService.performDummyMatch` uses a fixed safe candidate for oversized input,
  preserving a dummy comparison without throwing.
- `MfaManagementService.requirePassword` rejects overlong input before calling BCrypt and
  audits `password_too_long`.
- Existing behavior still returns `401 invalid_credentials`.

**Regression tests.**

- `AuthenticationServiceTest.overlongMultibytePasswordUsesSafeDummyComparison`
- `AuthenticationServiceTest.passwordBeyondBcryptByteLimitNeverReachesTheDatabase`
- `MfaManagementServiceTest.reauthenticationRejectsOverlongMultibytePasswordWithoutBcryptCall`
- `AuthApiIT.overlongMultibytePasswordIsRejectedAsUnauthorizedAndAuditedWithCorrelationId`
- `MfaFlowIT.reauthenticationRejectsOverlongMultibytePasswordWithoutServerError`

### Medium 2 — dev refresh cookie was unusable

**Problem.** `application-dev.yml` set `refresh-cookie-secure: false` but left the cookie
named `__Secure-sa_rt`. Browsers reject `__Secure-` cookies without `Secure`.
`MfaProperties` validated this combination; `AuthProperties` did not.

**Fix.**

- Dev profile uses `refresh-cookie-name: sa_rt`.
- `AuthProperties` rejects a `__Secure-` cookie name when `refresh-cookie-secure` is false.

**Regression tests.**

- `ConfigurationYamlTest.devProfileUsesNonSecureCookieNameForInsecureLocalHttp`
- `ConfigurationPropertiesBindingTest.rejectsSecurePrefixedRefreshCookieWithoutSecureFlag`

### Medium 3 — production could inherit development JWT and CORS defaults

**Problem.** Base configuration defaulted the JWT issuer, audience, key ID, private-key path,
and CORS origins to development values. `application-prod.yml` did not require explicit
production values.

**Fix.**

- `application-prod.yml` requires `SECUREAUTH_JWT_ISSUER`, `SECUREAUTH_JWT_AUDIENCE`,
  `SECUREAUTH_JWT_KEY_ID`, `SECUREAUTH_JWT_PRIVATE_KEY_PATH`, and
  `SECUREAUTH_CORS_ALLOWED_ORIGINS`.
- No fallback exists; startup fails fast when a value is missing.
- Development key material cannot be inherited silently.

**Regression test.**

- `ConfigurationYamlTest.productionProfileRequiresExplicitJwtAndCorsConfiguration`

### Medium 4 — readiness did not reflect PostgreSQL or Redis

**Problem.** The readiness group contained only `readinessState`. An instance could report
`UP` while an authentication dependency was unavailable. The standard probe endpoints did
exist; the gap was the group composition.

**Fix.**

- Readiness includes `readinessState,db,redis`.
- Liveness remains independent of external dependencies.
- `/livez` and `/readyz` are not enabled; the standard probe paths are used.

**Regression test.**

- `HealthProbeIT.exposesLivenessAndDependencyAwareReadiness`

### Medium 5 — trusted-proxy configuration was unused

**Problem.** `secureauth.security.trusted-proxies` was bound but never read.
`ClientRequest` used `getRemoteAddr()` only, so behind a reverse proxy all clients shared the
proxy address. Per-IP rate limits and audit IPs were weakened.

**Fix.**

- `ClientIpResolver` trusts `Forwarded`/`X-Forwarded-For` only when the direct peer is in
  the configured proxy list.
- The chain is walked from the nearest hop towards the client and stops at the first
  untrusted address.
- Malformed, oversized, over-hop, hostname, obfuscated, and CIDR values are rejected.
- IPv4, IPv6, and bracketed IPv6-with-port forms are handled.
- `ClientRequestFactory` combines the resolved address with the correlation ID.
- Invalid trusted-proxy configuration fails startup.

**Regression tests.**

- `ClientIpResolverTest` (untrusted peers, trusted chains, spoofed left entries, `Forwarded`,
  IPv6, malformed values, invalid configuration)
- `TrustedProxyIT` (rate-limit and audit attribution through a trusted peer; untrusted peer
  ignores forwarded headers)

### Low 6 — recovery verification lacked the per-ticket rate limit

**Fix.** `MfaManagementService.verifyRecovery` now calls
`rateLimitService.checkMfaVerifyTicket(rawTicket)`, matching `verifyTotp`.

**Regression test.** `MfaManagementServiceTest.recoveryVerificationAppliesPerTicketRateLimit`

### Low 7 — development Swagger UI was unreachable

**Problem.** springdoc was enabled in dev, but documentation paths fell through to the
authenticated `anyRequest` rule.

**Fix.**

- `DevApiDocsSecurityConfig` registers a dedicated `dev`-profile chain scoped to
  `/swagger-ui.html`, `/swagger-ui/**`, and `/v3/api-docs/**`.
- Production has no documentation chain and springdoc remains disabled.

**Regression tests.**

- `DevApiDocsIT.devDocsArePublicAndDescribeTheApi`
- `DevApiDocsIT.devDocsChainDoesNotOpenApplicationEndpoints`
- `SecurityFilterChainIT.apiDocsAreNotPublicOutsideDevProfile`

### Low 8 — correlation IDs were not observable

**Problem.** `X-Request-Id` was stored in audit rows but not echoed, not placed in the MDC,
and not available to logs.

**Fix.**

- `RequestCorrelationFilter` validates or generates the ID, sets a request attribute, echoes
  `X-Request-Id`, and manages the MDC lifecycle.
- `ClientRequestFactory` uses the validated request attribute.
- `ClientRequest` validates `[A-Za-z0-9._-]{1,64}` and generates a UUID otherwise.

**Regression tests.**

- `RequestCorrelationFilterTest`
- `SecurityFilterChainIT.correlationIdIsEchoedAndInvalidValuesAreReplaced`
- `AuthApiIT.overlongMultibytePasswordIsRejectedAsUnauthorizedAndAuditedWithCorrelationId`
  asserts the audit row and response header carry the same ID.

### Low 9 — Flyway V7 was not asserted

**Fix.** `PersistenceLayerIT` asserts migration version 7 and the new MFA challenge/replay
schema columns.

### Low 10 — OpenAPI and project documentation were incomplete

**Fix.**

- `OpenApiConfig` adds title, description, server, bearer security scheme, and endpoint tags.
- Operations annotate the public and authenticated endpoints.
- Added `README.md`, `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`,
  `docs/AUTH_FLOWS.md`, `docs/SETUP.md`, `docs/TROUBLESHOOTING.md`, and
  `docs/LIMITATIONS.md`.

### Process gap — no dependency vulnerability scan or SBOM

The offline build does not run OWASP Dependency-Check or produce an SBOM. Adding a plugin can
break offline verification. This remains a documented residual risk; scanning should run in
a network-enabled CI job.

### Phase 11A — forwarded-header ambiguity and production profile guards

**P11-01.** `ClientIpResolver` previously preferred `Forwarded` and silently ignored
`X-Forwarded-For` when both were present. A proxy that sanitized only one header allowed a
client-supplied value in the other header to affect rate-limit keys and audit attribution.

**Fix.**

- Added `secureauth.security.forwarded-header-policy` with `REJECT_AMBIGUOUS` (default),
  `X_FORWARDED_FOR`, and `FORWARDED`.
- With the default, both headers must parse to the same validated chain. A conflicting,
  malformed, or partially parsed combination falls back to the socket peer; the rejected
  chain is not used for any later decision.
- Explicit policies ignore the non-selected header entirely.
- Trusted-peer checks, right-to-left chain walking, and all existing parsing limits are
  unchanged.

**Regression tests.**

- `ClientIpResolverTest` (conflicting, agreeing, malformed, policy-selected, absent configured
  header, conflicting chains containing trusted addresses)
- `TrustedProxyIT` (conflicting headers use the socket peer; agreeing headers use the chain)

**P11-07.** Production validation was skipped entirely when no profile was active, and
`prod` did not reject development signing-key paths or the development issuer/key ID.

**Fix.**

- Startup now requires an explicit `dev`, `test`, or `prod` profile.
- `prod` cannot be combined with `dev` or `test`.
- `prod` rejects development/test key paths, the development issuer, and the development key
  ID, in addition to the existing fail-open and HSTS checks.
- `dev` and `test` remain usable, and the permitted `dev + test` combination is preserved.

**Regression tests.**

- `ProductionConfigurationValidatorTest` (valid prod, dev/test/blank key paths, dev issuer,
  dev key ID, missing/unknown profile, `dev + test`, `prod + dev`, `prod + test`)
- `ConfigurationYamlTest` (forwarded-header policy default)
- `ConfigurationPropertiesBindingTest` (policy binding)

## Approval decisions applied

- **A.** Dev-only OpenAPI access via a dedicated `dev` security chain; production disabled.
- **B.** Production requires explicit JWT and CORS configuration; missing values fail fast.
- **C.** Trusted-proxy-aware client IP resolution with spoofing and rate-limit/audit tests.
- **D.** Readiness includes PostgreSQL and Redis; liveness remains dependency-independent.

## Verification

Command:

```powershell
Set-Location E:\SecureAuth
.\mvnw.cmd -B -ntp -o clean verify
```

The final test counts, artifact path, and artifact size are reported with the Phase 7 delivery
and are available in the Surefire/Failsafe reports under `target/`.

## Remaining risks

See [LIMITATIONS.md](LIMITATIONS.md). Residual risks include the absence of an independent
security review, no dependency scan in the offline build, no automatic cleanup/retention, no
TOTP key rotation, and operational dependencies on correct proxy/CORS configuration.
