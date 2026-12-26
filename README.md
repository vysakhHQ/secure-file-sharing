# SecureShare

Monorepo for **SecureShare**, a security-focused private file-sharing application.

## Status & Milestones

All 8 engineering milestones are implemented locally:
- **Milestone 1**: Monorepo foundation, PostgreSQL 18 + Prisma 7 schema, `/api/v1/health`, and status page.
- **Milestone 2**: Google OpenID Connect (Authorization Code Flow + PKCE S256), explicit JWKS signature/issuer/audience/expiry/nonce verification, SHA-256-hashed PostgreSQL server-side sessions with rotation, and synchronizer-token + `Origin`/`Referer` CSRF protection.
- **Milestone 3**: Direct-to-S3/MinIO uploads via short-lived presigned PUT URLs (`If-None-Match: *`), magic-byte verification, full-file bounded streaming UTF-8 validation for `text/plain`, and local MinIO setup.
- **Milestone 4**: Centralized file-access authorization (owner & valid `FileGrant`), safe metadata endpoint, and short-lived presigned GET downloads (`60–120s`, RFC 6266/5987 `Content-Disposition: attachment`).
- **Milestone 5**: Secure, expiring, and permanently revocable bearer-token share links (`/share/:token`, 256-bit tokens stored strictly as SHA-256 hashes, `no-referrer` policy).
- **Milestone 6**: Persistent security audit logging (`GET /api/v1/audit-logs`, owner-only paginated read API) and atomic distributed Redis-backed rate limiting (fail-closed `503`, pre-auth IP protection).
- **Milestone 7**: Cohesive React + TypeScript + Vite frontend (`Files` dashboard, direct upload/download, share-link management, public share page, read-only `Activity` page).
- **Milestone 8**: Final QA, security hardening (`x-powered-by` disabled and API security headers `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`), dependency audit review, documentation, and GitHub delivery.

> **Important honesty note**: Local verification runs against PostgreSQL, Redis, and **MinIO** (S3-compatible object storage) in Docker Compose. Testing against MinIO is **not** equivalent to testing against real AWS S3. Real **Google OAuth** sign-in and real **AWS S3** bucket/IAM/KMS behavior have not been verified in this environment because no production credentials were configured. This repository is prepared for release, not deployed to production.

## Architecture

```text
Browser (React + Vite, apps/web)
  │  • HttpOnly SameSite=Lax session cookie (path=/api/v1)
  │  • X-CSRF-Token header on state-changing requests
  │  • Referrer-Policy: no-referrer (meta + HTTP header)
  │  • Zero tokens/URLs persisted in localStorage or sessionStorage
  ▼
NestJS API (apps/api, /api/v1)
  ├── HealthModule       (/health — exempt from rate limiting)
  ├── AuthModule         (OIDC PKCE S256, JOSE JWKS verify, SessionService, SessionAuthGuard, CsrfGuard)
  ├── FilesModule        (Upload initiate/complete/cancel, FileAuthorizationService, safe downloads)
  ├── SharesModule       (Owner share CRUD + public bearer-token metadata/download)
  ├── AuditModule        (Centralized AuditService with secret-key stripping, owner-only /audit-logs)
  ├── RateLimitModule    (PreAuthRateLimitGuard + RateLimitGuard, atomic Lua fixed window)
  ├── S3Module           (AWS SDK v3 presigned PUT/GET, streaming inspection, SSE enforcement)
  └── PrismaModule       (PostgreSQL via @prisma/adapter-pg)
  │
  ├──► PostgreSQL 18     (users, sessions, oidc_auth_attempts, files, file_grants, share_links, audit_logs)
  ├──► Redis 8           (atomic distributed rate-limit counters; fail-closed 503 if unreachable)
  └──► AWS S3 / MinIO    (private bucket; browser uploads/downloads directly via presigned URLs)
```

## Project Structure

```text
secure-file-sharing/
├── apps/
│   ├── api/
│   │   ├── prisma/             # Prisma 7 schema & SQL migrations
│   │   ├── scripts/            # Localhost-only MinIO bucket init script
│   │   ├── src/                # NestJS modules, guards, services, configs
│   │   └── test/               # Supertest e2e tests (PostgreSQL, Redis, MinIO)
│   └── web/
│       ├── index.html          # Declares <meta name="referrer" content="no-referrer" />
│       └── src/                # React UI components, shared API helpers, Vitest tests
├── packages/
│   └── shared/                 # Shared TypeScript contracts, constants, unit tests
├── docker-compose.yml          # Local PostgreSQL, MinIO, and Redis services
├── eslint.config.mjs           # Shared ESLint flat config
├── tsconfig.base.json          # Shared strict TypeScript base config
├── .env.example                # Safe environment template (placeholders only)
└── package.json                # Root npm workspace scripts
```

## Prerequisites

- Node.js `>= 22.12.0` (verified on `v24.13.0`)
- npm `11.x` (verified on `11.6.2`)
- Docker Desktop with Docker Compose

## Local Setup (Windows PowerShell)

1. Copy the environment template (replace local placeholder passwords if desired, keeping `DATABASE_URL` in sync):

   ```powershell
   Copy-Item .env.example .env
   ```

2. Install dependencies:

   ```powershell
   npm install
   ```

3. Start PostgreSQL (`127.0.0.1:5433`), MinIO (`127.0.0.1:9000` API, `127.0.0.1:9001` console), and Redis (`127.0.0.1:6379`):

   ```powershell
   npm run db:up
   npm run storage:up
   npm run redis:up
   ```

   *(PostgreSQL defaults to host port `5433` to avoid colliding with a local service on `5432`; API defaults to `3001`. MinIO uses `cgr.dev/chainguard/minio:latest` because official `minio/minio` community images are no longer publicly distributed on Docker Hub.)*

4. Initialize the private local MinIO bucket (the script refuses non-localhost endpoints):

   ```powershell
   npm run storage:init
   ```

5. Generate the Prisma Client, validate the schema, and apply migrations:

   ```powershell
   npm run prisma:generate
   npm run prisma:validate
   npm run prisma:migrate:deploy
   ```

   To create a new named migration during development:

   ```powershell
   npm exec --workspace=@secureshare/api -- prisma migrate dev --name <migration_name>
   ```

6. Build the shared package:

   ```powershell
   npm run build:shared
   ```

## Running Locally

Open two PowerShell terminals from the repository root:

- **Terminal 1 — NestJS API** (`http://localhost:3001`):

  ```powershell
  npm run dev:api
  ```

- **Terminal 2 — React Web App** (`http://localhost:5173`, proxies `/api` to `http://localhost:3001`):

  ```powershell
  npm run dev:web
  ```

## Stopping & Cleaning Up Local Services

```powershell
# Stop containers while preserving database/MinIO volumes
docker compose down

# View PostgreSQL logs
npm run db:logs
```

*(Use `docker compose down -v` only if you intentionally want to delete local PostgreSQL and MinIO data volumes.)*

## Configuring Google OAuth

1. Open [Google Cloud Console](https://console.cloud.google.com/) and select or create a project.
2. Under **Google Auth platform** (or **APIs & Services > OAuth consent screen**):
   - Choose **External** (or **Internal** for Google Workspace).
   - Set app name (`SecureShare`), support email, and developer contact email.
   - Add scopes: `openid`, `email`, and `profile`.
   - Add test users while the consent screen is in Testing mode.
3. Under **Clients** (or **APIs & Services > Credentials > Create Credentials > OAuth client ID**):
   - Type: **Web application**.
   - **Authorized JavaScript origins**:
     - Local: `http://localhost:5173`
     - Production: `https://<your-web-domain>`
   - **Authorized redirect URIs**:
     - Local: `http://localhost:5173/api/v1/auth/google/callback` (routed through Vite's same-origin proxy to port `3001`)
     - Production: `https://<your-web-or-api-domain>/api/v1/auth/google/callback`
4. Configure `.env` (never commit `.env`):

   ```env
   GOOGLE_OIDC_ISSUER=https://accounts.google.com
   GOOGLE_CLIENT_ID=<your-client-id>
   GOOGLE_CLIENT_SECRET=<your-client-secret>
   GOOGLE_REDIRECT_URI=http://localhost:5173/api/v1/auth/google/callback
   ```

   All three values (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`) must either be blank (dev/test only) or set together. Production startup fails if any is missing or if `GOOGLE_REDIRECT_URI` / `GOOGLE_OIDC_ISSUER` does not use `https://`.

## AWS S3 Production Configuration & Encryption

For production AWS S3:
- Keep the bucket **private** (enable S3 **Block Public Access** on all 4 settings; disable ACLs via **Object Ownership: Bucket owner enforced**).
- Configure S3 **Bucket Policy** to deny insecure transport (`aws:SecureTransport: false`).
- Configure **CORS** on the bucket to allow direct browser `PUT` uploads only from your exact `WEB_ORIGIN` (`https://...`), with allowed headers `Content-Type`, `If-None-Match`, and `x-amz-server-side-encryption`.
- Enable **Server-Side Encryption**:
  - `S3_SERVER_SIDE_ENCRYPTION=AES256` (SSE-S3, default) or `S3_SERVER_SIDE_ENCRYPTION=aws:kms` (SSE-KMS).
  - Production startup **rejects** `S3_SERVER_SIDE_ENCRYPTION=none` (allowed only in dev/test for local MinIO without KMS).
- Use **IAM roles** (ECS task role, IRSA, or EC2 instance role) instead of static access keys: leave `S3_ACCESS_KEY_ID` and `S3_SECRET_ACCESS_KEY` unset, leave `S3_ENDPOINT` blank, and set `S3_FORCE_PATH_STYLE=false`.
- Minimum IAM policy for the API role (scoped to `arn:aws:s3:::<bucket>/uploads/*`):
  - `s3:PutObject` (for signing short-lived presigned PUT URLs with `If-None-Match: *`)
  - `s3:GetObject` (for signing short-lived presigned GET URLs and streaming validation)
  - `s3:HeadObject` (covered by `s3:GetObject` in S3 IAM; verifies existence & size)
  - `s3:DeleteObject` (for deleting invalid or cancelled uploads)
  - *(Plus `kms:GenerateDataKey` and `kms:Decrypt` on the KMS key if using `aws:kms`.)*
- Configure an **S3 Lifecycle Rule** to expire abandoned objects if needed (optional operational hardening).

## Redis Configuration & Rate Limiting

- Redis stores distributed fixed-window counters updated via an atomic Lua script (`INCR` + `PEXPIRE`).
- In production (`NODE_ENV=production`), `REDIS_URL` is **required** and should use `rediss://` (TLS) with authentication in managed deployments.
- Rate limiting is **fail-closed**: if Redis is unreachable or errors, rate-limited endpoints return HTTP `503 Service Unavailable` rather than becoming unlimited. `/api/v1/health` remains exempt so orchestrator liveness checks still report API/DB status.
- Exceeded limits return HTTP `429 Too Many Requests` with `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset`.
- `TRUST_PROXY` defaults to `false` (ignoring spoofed `X-Forwarded-For`). In production behind a reverse proxy/load balancer, set `TRUST_PROXY` to an explicit hop count (`1`–`5`), named range (`loopback`, `linklocal`, `uniquelocal`), or explicit proxy IP/CIDR list. `TRUST_PROXY=true` is rejected at startup.

| Policy | Endpoints | Scope | Default Limit |
| --- | --- | --- | --- |
| `unauthenticatedIp` | Protected routes with no session cookie (pre-auth) | IP | `30` / `60s` |
| `preAuthIp` | Protected routes with a session cookie (NAT-safe pre-auth ceiling) | IP | `300` / `60s` |
| `authStart` | `GET /auth/google` | IP | `10` / `60s` |
| `authCallback` | `GET /auth/google/callback` | IP | `10` / `60s` |
| `authSession` | `GET /auth/me`, `GET /auth/csrf`, `POST /auth/logout` | User (or IP) | `60` / `60s` |
| `uploadInitiate` | `POST /files/uploads/initiate` | User | `20` / `60s` |
| `uploadComplete` | `POST /files/uploads/:id/complete` | User | `30` / `60s` |
| `uploadCancel` | `DELETE /files/uploads/:id` | User | `30` / `60s` |
| `fileRead` | `GET /files`, `GET /files/:id` | User | `120` / `60s` |
| `fileDownload` | `GET /files/:id/download` | User | `60` / `60s` |
| `shareCreate` | `POST /files/:id/shares` | User | `20` / `60s` |
| `shareList` | `GET /files/:id/shares` | User | `60` / `60s` |
| `shareRevoke` | `DELETE /files/:id/shares/:shareId` | User | `30` / `60s` |
| `publicShareMeta` | `GET /shares/:token` | IP | `30` / `60s` |
| `publicShareDownload` | `GET /shares/:token/download` | IP | `15` / `60s` |
| `auditLogs` | `GET /audit-logs` | User | `60` / `60s` |

## API Endpoints (`/api/v1`)

- `GET /health` — API & PostgreSQL health check (exempt from rate limits)
- `GET /auth/google` — initiate Google OIDC sign-in (PKCE S256)
- `GET /auth/google/callback` — OIDC callback handler
- `GET /auth/me` — authenticated user's safe profile (`401` if unauthenticated)
- `GET /auth/csrf` — session-bound CSRF token (`401` if unauthenticated)
- `POST /auth/logout` — revoke session and clear cookie (session + `X-CSRF-Token`)
- `GET /files` — list the authenticated user's `AVAILABLE` files
- `GET /files/:id` — safe metadata for an authorized `AVAILABLE` file (`404` if unauthorized/unavailable)
- `GET /files/:id/download` — short-lived presigned GET URL (`60–120s`, `Cache-Control: no-store`, safe `Content-Disposition: attachment`)
- `POST /files/uploads/initiate` — validate metadata, create `PENDING` record, return 120s presigned PUT URL (CSRF)
- `POST /files/uploads/:id/complete` — verify object existence, size, and signature (full streaming UTF-8 check for `text/plain`); mark `AVAILABLE` or delete & mark `FAILED` (CSRF)
- `DELETE /files/uploads/:id` — cancel owner's `PENDING` upload and delete object (CSRF)
- `POST /files/:id/shares` — create expiring share link (`1h..30d`, default `7d`, returns raw URL once; CSRF)
- `GET /files/:id/shares` — list safe share-link metadata (no tokens or hashes)
- `DELETE /files/:id/shares/:shareId` — permanently revoke share link (CSRF)
- `GET /shares/:token` — public bearer-token metadata (`400`/`404`/`410`, `Cache-Control: no-store`)
- `GET /shares/:token/download` — public short-lived presigned GET URL (`400`/`404`/`410`, `Cache-Control: no-store`)
- `GET /audit-logs` — paginated owner-only audit logs (`page`, `limit` max `100`, optional `action` and `outcome`, newest first)

## Required Environment Variables

See [`.env.example`](.env.example) for the complete annotated list. In production (`NODE_ENV=production`), startup validation enforces:

| Variable | Production Requirement |
| --- | --- |
| `NODE_ENV` | `production` |
| `DATABASE_URL` | Required PostgreSQL connection string (TLS recommended, e.g., `sslmode=require`) |
| `WEB_ORIGIN` | Required `https://` origin (no path, query, or fragment) |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | All three required; `GOOGLE_REDIRECT_URI` and `GOOGLE_OIDC_ISSUER` must use `https://` |
| `SESSION_COOKIE_SECURE` | Must be `true` (default `true` in production; `false` rejected) |
| `S3_REGION`, `S3_BUCKET` | Required |
| `S3_ENDPOINT` | Omit for AWS S3 (if set in production, must use `https://`) |
| `S3_FORCE_PATH_STYLE` | `false` for AWS S3 |
| `S3_SERVER_SIDE_ENCRYPTION` | `AES256` (default) or `aws:kms` (`none` rejected in production) |
| `REDIS_URL` | Required (`redis://` or `rediss://`; prefer `rediss://` with auth) |
| `TRUST_PROXY` | Set explicitly (`1..5`, subnet name, or proxy IP/CIDR); `true` rejected |

## Production Deployment Checklist

- [ ] Serve frontend and API exclusively over HTTPS with HSTS configured at the reverse proxy/CDN.
- [ ] Configure `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and a strict Content Security Policy (CSP) on static frontend hosting (in addition to `<meta name="referrer" content="no-referrer" />` in `apps/web/index.html` and API headers in `apps/api/src/main.ts`).
- [ ] Route `/api/v1/*` and `/` on the same origin where possible, keeping `WEB_ORIGIN` and Google OAuth redirect URIs aligned.
- [ ] Run `npm run prisma:migrate:deploy` as a controlled release step before serving traffic.
- [ ] Provision private S3 bucket with Block Public Access, bucket-owner-enforced ownership, TLS-only policy, minimal CORS, encryption (`AES256`/`aws:kms`), and least-privilege IAM role (no static keys).
- [ ] Provision managed Redis with TLS (`rediss://`), authentication, and monitoring for `503` fail-closed responses.
- [ ] Provision managed PostgreSQL with TLS, automated backups, and encryption at rest.
- [ ] Store secrets in a secret manager (never commit `.env`).
- [ ] Set `TRUST_PROXY` accurately for your ingress topology and verify client IP derivation.
- [ ] Smoke-test real Google OAuth sign-in, direct browser S3 upload/download (CORS + SSE + presigned URL expiry), share links, revocation, audit logs, and rate limiting in staging before production launch.

## Verification & Tests

```powershell
# Lint (ESLint flat config across all workspaces)
npm run lint

# Type-check all workspaces
npm run typecheck

# Unit tests (shared, api, web)
npm run test

# API e2e & integration tests (requires PostgreSQL migrated, MinIO initialized, and Redis running)
npm run test:e2e

# Production builds (shared, api, web)
npm run build

# Dependency security audit
npm audit --audit-level=high
```

## Known Limitations & Unresolved Dependency Advisories

- **Unresolved `npm audit` findings (Prisma `7.10.1`)**: `npm audit --audit-level=high` reports 4 high-severity entries stemming from 2 upstream advisories under the `prisma` CLI devDependency (`prisma@7.10.1`):
  - `GHSA-7589-6fvf-x4pw` (`effect <=3.22.0`, via `@prisma/config`) — ReDoS in `Schema.TemplateLiteral` compiled regex.
  - `GHSA-f763-mv98-7rv9` (`mysql2 <=3.24.6`, via `prisma`) — SQL injection under MySQL `NO_BACKSLASH_ESCAPES` mode (SecureShare uses PostgreSQL via `@prisma/adapter-pg`, not MySQL).
  - As of 2026-12-26, `7.10.1` is the latest stable Prisma 7.x release; no compatible patched Prisma 7 release exists, and `prisma@8.0.1` has no stable `@prisma/client@8` or `@prisma/adapter-pg@8` counterpart. Advisories are intentionally kept visible rather than suppressed or bypassed with unsafe overrides.
- **Unverified external integrations**: Real Google OAuth and production AWS S3 have not been tested locally due to missing external credentials/AWS account access.
- **Forward-compatible schema fields not yet exposed**: `User.passwordHash`, `ShareLink.passwordHash`, `ShareLink.maxDownloads`, `ShareLink.downloadCount`, and `File.checksumSha256` exist from the initial Milestone 1 schema and are unused.
- **General file deletion / grant management UI**: Intentionally out of scope; only pending-upload cancellation exists, and `FileGrant` rows are enforced by the backend without grant-creation endpoints.
