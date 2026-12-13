# Docker Compose local deployment

> **Status:** local demonstration only. This stack is **not** a production deployment,
> does **not** terminate TLS, has **not** been security-certified, and has **not** been
> image-scanned. See [LIMITATIONS.md](LIMITATIONS.md).

The Compose stack runs the React SPA, the Spring Boot API, PostgreSQL, and Redis on one
Docker network. Only the proxy publishes a host port, and that port is bound to loopback by
default.

## Architecture

```text
Browser
  |
  | http://localhost:8080 (loopback only)
  v
+--------------------------------------+
| proxy: nginx unprivileged            |
|  /          -> static SPA            |
|  /api/      -> backend:8080          |
|  /healthz   -> proxy health          |
+------------------+-------------------+
                   | app network (internal)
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
| postgres-data |     | redis-data    |
+---------------+     +---------------+
```

- The SPA and API are same-origin. The SPA is built with `VITE_API_BASE_URL=/`, which
  becomes an empty Axios base URL and produces relative `/api/...` requests.
- The backend is not published to the host. PostgreSQL and Redis are internal only.
- The proxy and backend have fixed addresses on the dedicated `app` network so the
  backend's trusted-proxy setting remains stable across container recreation.
- The proxy overwrites `X-Forwarded-For` with the address it observed and removes any
  client-supplied `Forwarded` header. The backend trusts only the proxy address and uses
  `X_FORWARDED_FOR`.

In this local port-published setup, nginx observes the Docker `edge` gateway (verified as
`172.20.0.1`) as the request peer rather than the browser's LAN address, so all local
clients share that attribution. This is acceptable for a loopback demonstration, but it
means per-IP rate limiting is coarse. A real deployment must terminate TLS at a managed
proxy/load balancer and use PROXY protocol or a trusted `real_ip` configuration if
per-client addresses are required; do not blindly trust client-supplied forwarding
headers. The backend's trust boundary remains the fixed `app`-network proxy address, and
the local proxy sends `X-Forwarded-Proto: http` because the demonstration has no TLS.

## Prerequisites

- Docker Desktop/Engine with Linux containers and Compose v2.
- JDK 21 if you use the secret-generation helper (the project already requires JDK 21 to
  build).
- Network access for the image build: Maven Central and the npm registry are used inside
  the multi-stage builds. The host Maven offline build is unaffected.

## First-time setup

From `E:\SecureAuth`:

```powershell
# Generates .env and secrets/prod/jwt-private.pem without overwriting existing files.
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\generate-local-docker-secrets.ps1

# Review the generated local demonstration values before starting.
notepad .env

docker compose config --quiet
docker compose build
docker compose up -d --wait
```

Open `http://localhost:8080`.

The helper refuses to overwrite an existing `.env` or JWT key. Use `-Force` only when you
intentionally want to replace them:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\generate-local-docker-secrets.ps1 -Force
```

You can also copy `.env.docker.example` to `.env` and fill in every placeholder manually.

### Secret generation and permissions

- The helper generates a new **2048-bit RSA PKCS#8** private key at
  `secrets/prod/jwt-private.pem`. The application requires PKCS#8 PEM, not PKCS#1.
- It generates separate 32-byte Base64 TOTP encryption and recovery-code pepper values.
- The Compose stack never reads or mounts the development keys under `secrets/dev/`, and
  they are not copied into an image.
- `secrets/`, `.env`, and all `*.pem`/`*.key` files are excluded by `.dockerignore`.
- Compose mounts the file as a read-only secret at `/run/secrets/jwt-private.pem`
  (`RW=false`). The backend runs as UID/GID `10001` and reads it successfully.
- Docker Compose (non-Swarm) ignores secret `uid`, `gid`, and `mode` settings and
  bind-mounts the host file. Use the short form; a long form with those settings produces
  a "not supported, they will be ignored" warning.
- On Docker Desktop for Windows the bind mount is reported inside the container as
  `root:root` with mode `0777` because of the host filesystem, but it is mounted
  read-only. This is a host-bind-mount artifact, not a permission change made by this
  project. Do not weaken the host file or copy the key into an image to work around it.
  The effective controls are the read-only mount, the non-root consumer, the
  single-container scope, and exclusion from every build context.
- Production must use an orchestrator secret or secret manager that supplies an explicit
  `0400`/`0440` file owned by the runtime UID; do not use a host bind mount or `.env` for
  production secrets.
- Verify the mount and read-only behavior with:

  ```powershell
  docker inspect --format '{{json .Mounts}}' secureauth-backend-1
  docker compose exec -T backend ls -ln /run/secrets/jwt-private.pem
  docker compose exec -T backend sh -c 'echo tamper >> /run/secrets/jwt-private.pem'
  ```

  The mount must report `"RW":false`, the key must be readable by `10001`, and the write
  attempt must fail with `Read-only file system`.
- The `.env` file is git-ignored and is not part of either image.
- `.env` values are visible to a local Docker administrator through `docker inspect`.
  They are demonstration values, not a production secret-management design.

### Local HTTP is not TLS

The local stack speaks HTTP on loopback. `prod` forces `Secure` cookies and HSTS, which
modern browsers accept for `localhost`/`127.0.0.1`; HSTS delivered over plain HTTP is
ignored by browsers. This is a local demonstration convenience, **not** a production TLS
configuration. Real deployment must terminate TLS before the stack and use an HTTPS public
origin; see [Local demonstration versus production](#local-demonstration-versus-production).

## Configuration

Compose reads `.env` for interpolation. The main values are:

| Variable | Purpose |
|---|---|
| `APP_PORT` | Loopback host port for the proxy (default `8080`) |
| `PUBLIC_ORIGIN` | Public origin used as the JWT issuer; must be HTTP(S) origin without a trailing slash |
| `SECUREAUTH_CORS_ALLOWED_ORIGINS` | Exact browser origins, comma-separated |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | PostgreSQL initialization and backend credentials |
| `REDIS_PASSWORD` | Redis authentication password |
| `SECUREAUTH_JWT_AUDIENCE`, `SECUREAUTH_JWT_KEY_ID` | JWT audience and key ID |
| `SECUREAUTH_CRYPTO_TOTP_ENC_KEY` | Base64 32-byte AES-256 key for TOTP secrets |
| `SECUREAUTH_CRYPTO_TOTP_ENC_KEY_ID` | Key identifier stored with TOTP ciphertext |
| `SECUREAUTH_CRYPTO_RECOVERY_CODE_PEPPER` | Base64 32-byte recovery-code pepper |
| `DOCKER_SUBNET`, `PROXY_IP`, `BACKEND_IP` | Dedicated app network and fixed addresses |

Hardcoded in `compose.yaml` for this demonstration:

- `SPRING_PROFILES_ACTIVE=prod`
- `SECUREAUTH_SECURITY_REVOCATION_FAIL_OPEN=false`
- `SECUREAUTH_SECURITY_HSTS_ENABLED=true`
- `SECUREAUTH_SECURITY_FORWARDED_HEADER_POLICY=X_FORWARDED_FOR`
- `SECUREAUTH_JWT_PRIVATE_KEY_PATH=/run/secrets/jwt-private.pem`

If you change `APP_PORT`, update `PUBLIC_ORIGIN` and
`SECUREAUTH_CORS_ALLOWED_ORIGINS` to match. If you change `DOCKER_SUBNET`, update
`PROXY_IP`, `BACKEND_IP`, and the trusted proxy value together. The helper derives the
origin and CORS values from `-AppPort`.

### Health, startup, and migrations

| Check | Endpoint/command |
|---|---|
| Backend liveness | `GET /actuator/health/liveness` (internal) |
| Backend readiness | `GET /actuator/health/readiness` (internal; includes DB and Redis) |
| Proxy health | `GET http://localhost:${APP_PORT}/healthz` |
| Compose readiness | `docker compose up -d --wait` |
| Database migration | Flyway runs at backend startup; schema must already be owned by the configured user |

Startup order is PostgreSQL/Redis healthy, then backend readiness healthy, then proxy.
PostgreSQL initializes the database/user only on an empty volume. Flyway applies `V1`–`V7`
and Hibernate validates the schema.

### Read-only filesystems and capabilities

The backend and proxy run with `read_only: true`, `cap_drop: [ALL]`, and
`no-new-privileges:true`. Only these narrow writable paths are provided:

| Service | Path | Why |
|---|---|---|
| backend | `/tmp` | JVM/Tomcat temporary files |
| proxy | `/tmp` | nginx temporary files and runtime state |
| proxy | `/var/cache/nginx` | nginx cache and temporary request bodies |
| proxy | `/var/run` | nginx runtime state/pid where the image expects it |

PostgreSQL and Redis use named volumes for their data and are not read-only. If a future
image update requires another writable path, add only that path and document it here.

The container runtime configuration can be inspected with:

```powershell
docker inspect --format '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}}' secureauth-backend-1
docker compose exec -T backend id
docker compose exec -T proxy id
```

## Image versions and updates

The Compose stack uses explicitly pinned tags:

| Purpose | Image |
|---|---|
| Backend build | `maven:3.9.16-eclipse-temurin-21` |
| Backend runtime | `eclipse-temurin:21.0.13.1_2-jre-alpine` |
| Frontend build | `node:24.23.0-alpine3.25` |
| Proxy runtime | `nginxinc/nginx-unprivileged:1.31.7-alpine3.24` |
| PostgreSQL | `postgres:17.12-alpine3.24` |
| Redis | `redis:7.4.12-alpine3.22` |

Resolved and verified on 2026-12-07 for `linux/amd64` (multi-arch manifest-list digests):

| Image | Resolved digest |
|---|---|
| `maven:3.9.16-eclipse-temurin-21` | `sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320` |
| `eclipse-temurin:21.0.13.1_2-jre-alpine` | `sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70` |
| `node:24.23.0-alpine3.25` | `sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54` |
| `nginxinc/nginx-unprivileged:1.31.7-alpine3.24` | `sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e` |
| `postgres:17.12-alpine3.24` | `sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73` |
| `redis:7.4.12-alpine3.22` | `sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe` |

The build/pull process resolves the actual local digests. Record them with:

```powershell
docker image inspect --format '{{json .RepoDigests}}' postgres:17.12-alpine3.24
docker buildx imagetools inspect postgres:17.12-alpine3.24
docker buildx imagetools inspect redis:7.4.12-alpine3.22
docker buildx imagetools inspect eclipse-temurin:21.0.13.1_2-jre-alpine
docker buildx imagetools inspect nginxinc/nginx-unprivileged:1.31.7-alpine3.24
```

With the containerd image store, `RepoDigests` can be empty for a locally pulled tag;
`imagetools inspect` prints the registry manifest-list digest. Re-resolve the digests before
rebuilding; tags can be repointed.

Update strategy:

1. Review patch releases and security advisories for the base images and application
   dependencies.
2. Bump the exact tag in the Dockerfile/Compose file; do not use `latest`.
3. Rebuild with `docker compose build --pull`.
4. Rerun the full verification described below.
5. Optionally pin the manifest digest (`image@sha256:...`) for stronger reproducibility.

## Operations

```powershell
docker compose ps
docker compose logs -f --no-color backend
docker compose logs -f --no-color proxy
docker compose restart backend
docker compose stop
docker compose down
```

`docker compose down` preserves the named volumes. `docker compose down -v` deletes
PostgreSQL and Redis data and is destructive.

Backup PostgreSQL before destructive changes:

```powershell
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > secureauth-backup.sql
```

Logs use the `json-file` driver with 10 MB × 3 rotation per service. `prod` also enables
ECS structured console logging. The proxy writes access/error logs to stdout/stderr.

## Troubleshooting

### `docker compose config` reports an unset variable

Copy `.env.docker.example` to `.env` and replace every placeholder, or run the helper. Do
not commit `.env`.

### Backend is unhealthy

```powershell
docker compose logs --tail=200 backend
docker compose exec -T postgres sh -c 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
docker compose exec -T redis sh -c 'redis-cli ping'
```

Common causes: PostgreSQL password mismatch on an existing volume, missing JWT secret,
invalid Base64 crypto keys, CORS unset, or a `prod` guard rejection. A production-profile
startup also fails if the JWT issuer/key ID/key path looks like development material.

### Proxy returns 502

Check backend readiness and that the proxy is attached to the internal `app` network.
The backend is intentionally not published to the host.

### Login/refresh behaves oddly on HTTP

This is a local HTTP demonstration. Use `http://localhost:8080` or
`http://127.0.0.1:8080` (both are listed in CORS). Do not use a LAN hostname or a plain
HTTP non-loopback origin; secure cookies and the documented deployment assumptions are not
met. For real use, terminate TLS and use an HTTPS origin.

### Port 8080 is already in use

Stop the local backend or set `APP_PORT` (and update `PUBLIC_ORIGIN` and CORS) before
`docker compose up`.

### Secret key is unreadable by the backend

Verify the mounted file and the process identity:

```powershell
docker compose exec -T backend id
docker compose exec -T backend ls -l /run/secrets/jwt-private.pem
docker compose exec -T backend sh -c 'head -n 1 /run/secrets/jwt-private.pem'
```

The key must remain readable by the runtime user and the Docker administrator, and the mount
must remain read-only. Do not make the host file world-writable. On Docker Desktop for
Windows the container can report `0777` for a host bind mount even though the mount is
read-only; see [Secret generation and permissions](#secret-generation-and-permissions). On a
Linux host, ensure the source file's ownership/mode allows the Docker daemon to mount it and
container UID 10001 to read it. In production use a real secret manager or orchestrator
secret instead of a host file.

## Local demonstration versus production

This stack is a local demonstration. It is **not** production-ready and is **not**
security-certified. For production:

- Terminate TLS in front of the proxy and use an HTTPS `PUBLIC_ORIGIN`; do not use the
  local HTTP configuration.
- Review HSTS and `includeSubDomains` before enabling on a real domain.
- Supply JWT, database, Redis, and crypto secrets from a secret manager or orchestrator
  secret store, not `.env` or a local file.
- Use managed/backed-up PostgreSQL and appropriately persistent Redis, with least-privilege
  credentials and network policy.
- Replace the demonstration signing key and rotate keys under a documented process.
- Keep the trusted-proxy list restricted to managed proxy addresses; do not broaden it.
- Restrict CORS origins to exact HTTPS production origins.
- Add image vulnerability scanning, SBOM generation, image signing, dependency scanning,
  and CI policy checks.
- Add resource limits, monitoring, log aggregation, audit retention, backup/restore tests,
  and an operational runbook.
- Perform independent security review, penetration testing, and load/soak testing.

## Local verification snapshot

Verified on 2026-12-07 with Docker server 29.4.1 and Compose v5.1.3 on Windows/Docker
Desktop (`linux/amd64`):

- `docker compose build --pull` completed; `docker compose up -d --wait` reported all four
  services healthy.
- Backend started with the `prod` profile; Flyway validated 7 migrations; readiness was
  `{"status":"UP"}`.
- Backend ran as `10001:10001` and the proxy as `101:101`; both had read-only root
  filesystems, `cap_drop: ALL`, `no-new-privileges`, and zero effective capabilities.
  Only `/tmp` (backend) and `/tmp`, `/var/cache/nginx`, and `/var/run` (proxy) are
  configured writable; writes outside them failed in the tests.
- The JWT secret mount was read-only and parsed as a 2048-bit RSA key. The development key,
  the generated production-demo key, and `.env` values were not present in either image.
- Forwarded-header probes: a spoofed `X-Forwarded-For`/`Forwarded` through the proxy was
  replaced by the proxy-observed peer; a direct request from an untrusted container was
  attributed to that container's socket address. Both checks were repeated after a full
  `down`/`up`, with proxy `172.31.250.10` and backend `172.31.250.11` unchanged.
- Backend: 214 unit + 110 integration tests passed (324 total, 0 failures/errors/skipped).
  Frontend: 87 tests passed.
- Not performed: image vulnerability scan/SBOM, image signing, TLS termination test,
  browser automation, load/soak, penetration test, or production-readiness certification.

`docker images` reports the backend as `439 MB` and the frontend as `91.7 MB` (the local
containerd image store reports `144,591,748` and `25,997,574` bytes via
`docker image inspect .Size`). See the pinned tags and digests above.

## Verification checklist

```powershell
docker compose config --quiet
docker compose build --pull
docker compose up -d --wait
docker compose ps

# Health and routing
curl.exe -fsS http://localhost:8080/healthz
docker compose exec -T backend wget -qO- http://127.0.0.1:8080/actuator/health/readiness

# Non-root and read-only behavior
docker compose exec -T backend id
docker compose exec -T proxy id
docker compose exec -T backend sh -c 'touch /tmp/ok && ! touch /app/denied'
docker compose exec -T proxy sh -c 'touch /tmp/ok && ! touch /usr/share/nginx/html/denied'

# Secret and image hygiene
docker compose exec -T backend ls -l /run/secrets/jwt-private.pem
docker compose exec -T backend sh -c 'jar tf /app/app.jar | grep -Ei "secrets|test-classes|\.pem|\.key|(^|/)\.env" || true'

# Database/cache
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select 1"'
docker compose exec -T redis sh -c 'redis-cli ping'

# Backend tests on the host, offline
$env:JAVA_HOME='C:\Users\shrut\.jdks\jbr-21.0.8'
$env:Path="$env:JAVA_HOME\bin;$env:Path"
.\mvnw.cmd -B -ntp -o clean verify
```

The local stack does not replace the full test suite, image scanning, TLS testing, or a
production security review.
