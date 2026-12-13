# Threat model

## Scope

In scope:

- Account registration and password login
- Access-token issuance and validation
- Refresh-token rotation and revocation
- TOTP MFA, recovery codes, and MFA management
- CSRF and Origin enforcement
- Rate limiting
- Audit logging
- Configuration, secrets, and operational probes

Out of scope:

- Email verification and password reset
- Administrative business endpoints
- OAuth/OIDC federation, social login, WebAuthn
- Infrastructure hardening, TLS termination, and network policy
- Formal penetration testing, load testing, and certification

## Assets

| Asset | Impact if compromised |
| --- | --- |
| User passwords | Account takeover, credential reuse |
| Refresh tokens | Long-lived session takeover |
| Access tokens | Short-lived API access |
| TOTP secrets and recovery codes | MFA bypass |
| JWT private key | Forgery of arbitrary access tokens |
| Audit log | Loss of detection and forensic evidence |
| Redis rate-limit state | Brute-force and abuse controls weaken |
| Production configuration and key paths | Credential and key disclosure |

## Trust boundaries

1. **Untrusted client to SecureAuth.** All request headers, bodies, cookies, and forwarded
   addresses are untrusted unless validated.
2. **SecureAuth to PostgreSQL.** Trusted network dependency; contains credentials and
   security state.
3. **SecureAuth to Redis.** Trusted network dependency; contains ephemeral security state.
4. **Operator to configuration.** Environment variables and key files are trusted inputs but
   must not have insecure defaults.
5. **Reverse proxy to SecureAuth.** Trusted only when the proxy address/CIDR is explicitly
   configured.

## Threats and mitigations

### Credential attacks

| Threat | Mitigation |
| --- | --- |
| Password brute force | Per-IP and per-account Redis rate limits, temporary account lockout after repeated failures |
| Credential stuffing | Generic invalid-credentials response, per-account limits, audit events, optional MFA |
| Account enumeration at login | Same `401 invalid_credentials` for unknown account, wrong password, inactive account, and overlong password |
| Account enumeration at registration | Same `202 Accepted` response for new and duplicate addresses |
| Overlong password causing a server error | UTF-8 byte guard before every BCrypt call; safe dummy comparison preserves timing; returns `401` |
| Timing-based user discovery | Dummy BCrypt comparison on unknown accounts and invalid passwords |

### Session and token attacks

| Threat | Mitigation |
| --- | --- |
| Access-token forgery | RS256 signature, issuer/audience/key-id validation, expiry and clock-skew checks |
| Access-token replay after logout | Redis revocation store checked on every bearer request; fail-closed default |
| Refresh-token theft | Opaque high-entropy token, hash-at-rest, rotation on every use |
| Refresh-token replay | Reuse detection revokes the token family and audits the event |
| Session fixation | No server-side HTTP session; fresh tokens issued on login and refresh |
| Cookie theft via JavaScript | Refresh and MFA cookies are `HttpOnly` |
| Cross-site request forgery | CSRF token required for cookie-authenticated state-changing requests |
| Cross-origin abuse | Exact-origin allow-list plus Origin/Referer validation |
| Cookie leakage across sites | `SameSite=Strict` by default, scoped cookie paths |
| Insecure cookie over HTTP | `__Secure-` prefix requires `Secure`; configuration rejects the unsafe combination |
| Token leakage in URLs | Tokens are delivered in bodies or cookies, never query strings |

### MFA attacks

| Threat | Mitigation |
| --- | --- |
| Password-only access to MFA accounts | Login returns a challenge, not a session; only `MFA_CHALLENGE` authority is granted |
| Administrator bypass | Administrators without MFA are forced into enrollment |
| TOTP replay | Accepted time step is persisted; replayed codes are rejected |
| TOTP brute force | Per-ticket and per-IP limits, attempt counters, lock duration |
| Recovery-code brute force | Per-ticket, per-IP, and per-user limits; single use |
| Recovery-code theft | Hashes stored with a server-side pepper; codes shown once |
| MFA downgrade | Disable/regenerate require a valid password and a valid TOTP or recovery factor |
| Challenge fixation | Challenge ticket is random, hashed at rest, expiring, and bound to purpose |
| Challenge cookie replay | Challenge is consumed; replay guard applies |

### Injection and data attacks

| Threat | Mitigation |
| --- | --- |
| SQL injection | JPA parameter binding and Flyway-managed schema |
| Mass assignment | Explicit request records, no entity binding from request bodies |
| Sensitive data in logs | No passwords or raw tokens are logged; error responses avoid internals |
| Sensitive data at rest | BCrypt passwords, SHA-256 refresh/challenge hashes, AES-GCM TOTP secrets, peppered recovery hashes |
| Audit tampering | Append-only repository API and database permissions expected to restrict updates |

### Configuration and deployment

| Threat | Mitigation |
| --- | --- |
| Dev JWT key used in production | `prod` requires explicit issuer, audience, key ID, key path, and CORS origins; no fallback |
| Insecure dev cookies in production | `prod` forces `Secure` cookies; `__Secure-` prefix validated |
| Forwarded-header spoofing | Forwarded headers ignored unless the direct peer is a configured trusted proxy |
| Rate-limit evasion via proxy | Trusted-proxy chain resolution attributes limits to the real client |
| Rate-limit evasion via spoofed XFF | Untrusted peers cannot influence the resolved address |
| Documentation exposure | springdoc disabled by default; dev-only chain; production requires authentication |
| Dependency vulnerabilities | Not automatically scanned in the offline build; see residual risk |
| Secrets in source control | `.env.example` contains placeholders only; key files are expected outside source control |

### Availability

| Threat | Mitigation |
| --- | --- |
| Redis outage weakens revocation | Fail-closed default; readiness reports `DOWN` |
| PostgreSQL outage | Readiness reports `DOWN`; startup fails if unavailable |
| Brute-force resource exhaustion | Rate limits and bounded request validation |
| Large forwarded-header parsing | Header length and hop-count limits |
| Oversized password hashing cost | Byte-length guard before BCrypt |

## Residual risks

- No independent penetration test or formal threat-model review.
- No automated dependency vulnerability scan or SBOM in the offline build.
- Email verification and password reset are out of scope, so account recovery depends on
  MFA recovery codes.
- No automatic cleanup/retention job for expired refresh tokens, MFA challenges, or audit
  events.
- No TOTP key-rotation/re-encryption workflow.
- Administrators are trusted to configure proxies and CORS correctly; a misconfigured
  trusted-proxy range weakens IP attribution.
- Rate limiting is best-effort and shared-state dependent; a Redis outage degrades
  availability by design.
- Audit integrity ultimately depends on database permissions and backup controls.
- Secrets management, TLS, WAF, network segmentation, and host hardening are deployment
  responsibilities and are not implemented here.

## Security claims

This threat model documents intended controls and known gaps. It does not certify the
service as secure, production-ready, or compliant with any standard.
