# SecureAuth frontend

React + TypeScript single-page application for the SecureAuth Phase 1–7 backend. It covers
registration, password login, TOTP MFA challenges, authenticator enrollment, recovery-code
sign-in and regeneration, MFA disablement, an authenticated dashboard/profile/security area,
and a guarded administrator placeholder.

> **Status:** portfolio implementation. The frontend and backend are **not** production-ready
> and have **not** been security-certified.

## Requirements

- Node.js **22.12+** (verified with Node.js 24.14.0 and npm 10.2.0/12.2.3).
- A running SecureAuth backend on `http://localhost:8080` with the `dev` profile, or another
  origin listed in `SECUREAUTH_CORS_ALLOWED_ORIGINS`.
- The backend `dev` profile already allows `http://localhost:5173` and
  `http://localhost:3000`.

## Setup

```powershell
Set-Location E:\SecureAuth\frontend
npm install
Copy-Item .env.example .env.local
npm run dev
```

Open `http://localhost:5173`. The Vite dev server uses a fixed port so the backend CORS
allow-list matches.

### Environment variables

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `VITE_API_BASE_URL` | No | `http://localhost:8080` | Backend origin. No trailing slash. |

Only `VITE_*` values are exposed to the browser. Never place secrets, signing keys, client
secrets, or private credentials in a `VITE_*` variable.

The backend must allow the frontend origin with credentials enabled. In development this is
configured by `secureauth.cors.allowed-origins` in `application-dev.yml`; for any other
deployment set `SECUREAUTH_CORS_ALLOWED_ORIGINS` explicitly. The browser cannot bypass the
server's CORS, CSRF, or authorization decisions.

## Scripts

```powershell
npm run dev        # Vite dev server on http://localhost:5173
npm run typecheck  # tsc -b
npm test           # Vitest run (jsdom)
npm run test:watch # Vitest watch mode
npm run build      # typecheck + production build into dist/
npm run preview    # preview the production build on http://localhost:4173
```

The production build is written to `E:\SecureAuth\frontend\dist`:

```text
dist/index.html
dist/assets/index-*.css
dist/assets/index-*.js
```

## API integration

All requests use Axios with `baseURL` from `VITE_API_BASE_URL` and
`withCredentials: true`. Backend routes are under `/api/v1/auth`; `/api/v1/admin/**` is
reserved and currently has no business endpoints.

| UI action | Backend call |
| --- | --- |
| App bootstrap / CSRF | `GET /api/v1/auth/csrf` |
| Register | `POST /api/v1/auth/register` |
| Sign in | `POST /api/v1/auth/login` |
| Restore session | `POST /api/v1/auth/refresh`, then `GET /api/v1/auth/me` |
| MFA challenge | `POST /api/v1/auth/mfa/verify` or `POST /api/v1/auth/mfa/recovery` |
| Start enrollment | `POST /api/v1/auth/mfa/enroll` |
| Confirm enrollment | `POST /api/v1/auth/mfa/enroll/confirm` |
| MFA status | `GET /api/v1/auth/mfa` |
| Regenerate recovery codes | `POST /api/v1/auth/mfa/recovery-codes/regenerate` |
| Disable MFA | `POST /api/v1/auth/mfa/disable` |
| Sign out | `POST /api/v1/auth/logout` |

Errors are normalized from RFC 9457 problem responses. Application `code` values drive
specific messages (for example `mfa_invalid_code`, `mfa_challenge_invalid`, `rate_limited`,
`invalid_credentials`). Field errors from `errors` or `field` are attached to the relevant
form input.

## Authentication design

### Access and refresh tokens

- The access token is held **only in module-level memory** in `src/api/client.ts`.
- The refresh token remains in the backend's `HttpOnly` cookie. It is never readable by
  JavaScript and is never written to `localStorage`, `sessionStorage`, or IndexedDB.
- On a 401 for a non-refresh endpoint, the client attempts a single refresh and replays the
  original request once. Concurrent callers share the same refresh promise
  (`src/lib/singleFlight.ts`) to avoid refresh-token rotation races inside a tab.
- If refresh fails, the in-memory token is cleared and the provider moves to the
  `anonymous:expired` state. Protected routes redirect to `/login` with a session-expired
  notice.
- The provider also schedules a proactive refresh shortly before token expiry.

### CSRF

- A CSRF token is fetched from `/api/v1/auth/csrf` before unsafe requests and cached in
  memory. The same token is sent as the header named by the server (`X-XSRF-TOKEN`).
- A 403 is retried with a refreshed CSRF token **only** when the server explicitly identifies
  a CSRF failure (`code: csrf_invalid`/`csrf_missing`, or a `detail` that names CSRF).
  Generic authorization 403s are never retried.

### MFA challenge isolation

- Password login success and MFA challenge state are separate states. A challenge is not an
  authenticated session and never receives an access token.
- The challenge cookie is `HttpOnly`; after a reload the UI restores only non-sensitive
  metadata (purpose, accepted methods, expiry, validated same-origin `returnTo`) from
  `sessionStorage`. No OTP, password, recovery code, access token, or refresh token is stored.
- Expired or rejected challenges are shown as expired and verification is disabled. Users can
  restart sign-in, which clears local challenge state and is best-effort server logout.
- Administrator accounts without MFA receive an enrollment challenge at login; confirming
  enrollment issues fresh tokens and revokes older sessions.

### Authorization

- Route guards are a convenience only. `/api/v1/admin/**` requests remain subject to
  server-side `ROLE_ADMIN` **and** MFA-authenticated authorization.
- The admin UI requires both `ROLE_ADMIN` and `mfaAuthenticated`; otherwise it shows an access
  explanation instead of admin content.
- Client-side validation mirrors the backend password policy, but the backend is
  authoritative.

## Testing

Vitest + Testing Library + jsdom cover:

- Validation rules and safe same-origin `returnTo` handling.
- RFC 9457 error normalization, rate-limit headers, and strict CSRF-failure detection.
- CSRF caching, bearer/CSRF request headers, single-flight refresh, refresh failure handling,
  and the no-blind-403-retry rule.
- MFA challenge persistence, expiry, and rejection of malformed values.
- Provider bootstrap, login challenge transition, MFA verification, logout, MFA disable, and
  session expiry.
- Route guards for anonymous, MFA challenge, authenticated, non-admin, non-MFA admin, and
  MFA-authenticated admin states.
- Login, registration, MFA challenge, MFA enrollment + QR/recovery codes, security settings,
  and dashboard rendering/behavior.
- Recovery-code acknowledgement and clipboard use without persistence.

Tests do not hit a live backend. Backend integration tests (including a CORS regression test
for `http://localhost:5173`) live under `src/test/java`.

## Backend development

```powershell
Set-Location E:\SecureAuth
$env:JAVA_HOME = 'C:\Users\shrut\.jdks\jbr-21.0.8'
.\mvnw.cmd -B -ntp -o clean verify
```

Integration tests use Testcontainers PostgreSQL 17 and Redis 7, so Docker must be running. The
backend does not need to be running for frontend unit tests.

## Project structure

```text
frontend/
├── src/
│   ├── api/          Axios client, endpoint wrappers, types, error normalization
│   ├── auth/         provider, context/useAuth, guards, challenge storage
│   ├── components/   layout, forms, alerts, cards, recovery-code UI
│   ├── lib/          validation, formatting, countdown, clipboard, single-flight
│   ├── pages/        login, register, MFA challenge/enroll, dashboard, profile,
│   │                 security, admin, not-found
│   ├── test/         Vitest setup and provider/test helpers
│   ├── App.tsx       route map
│   ├── index.css     Tailwind v4 theme and base styles
│   └── main.tsx      application entry point
├── dist/             production build output (git-ignored)
├── .env.example
├── index.html
├── package.json
├── tsconfig*.json
└── vite.config.ts
```

## Limitations

- Email verification, self-service password reset, and account deletion are not implemented
  in the backend and therefore not exposed in the UI.
- `/me` returns only user/session identifiers, roles, MFA state, and expiry; profile email and
  display name cannot be displayed.
- The admin area is a guarded placeholder because the backend reserves but does not implement
  admin business endpoints.
- Recovery codes can only be shown once, immediately after generation. Losing both the
  authenticator and recovery codes requires an operator-assisted recovery process.
- The frontend is not a substitute for a production security review, CSP/header deployment
  configuration, dependency scanning, or operational monitoring.
