# EOSA Render + Neon deployment

This is a single-tenant private demonstration deployment. Render hosts the FastAPI service; Neon hosts the persistent PostgreSQL register. The Render blueprint provisions the web service only. Neon and Google OAuth credentials must be created in their respective accounts.

## 1. Create Neon PostgreSQL

1. Create a Neon project in a region close to the Render service.
2. Create a dedicated database role for EOSA; do not use the Neon owner role.
3. Copy the pooled PostgreSQL connection string from Neon and retain TLS/SSL parameters.
4. Keep the URL private. Do not commit it or paste it into issues or logs.

Set the full connection string as Render's `DATABASE_URL`. The app converts standard `postgresql://` and `postgres://` URLs to the SQLAlchemy psycopg driver automatically.

## 2. Configure Google OpenID Connect

The first release uses Google OIDC and a strict email allowlist. It is not yet enterprise federation or role-based access control.

1. In Google Cloud Console, create an OAuth client ID of type Web application.
2. Add the exact deployed Render callback URL as an authorised redirect URI, e.g. `https://eosa-dashboard.onrender.com/auth/callback`.
3. Add the Render origin as an authorised JavaScript origin if requested by the provider console.
4. Set `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, and the exact `OIDC_REDIRECT_URI` in Render.
5. Set `ALLOWED_EMAILS` to the comma-separated list of permitted Google account email addresses.
6. Keep `AUTH_DISABLED=false`. Render generates `SESSION_SECRET` from the blueprint; rotate it if it is ever exposed.

Only verified Google email addresses in the allowlist can sign in. The authenticated email is recorded as the reviewer on disposition events. Every allowlisted user currently has the same read/write permissions.

## 3. Deploy to Render

1. Connect the private GitHub repository to Render.
2. Create a Blueprint deployment from the repository root; Render reads `render.yaml`.
3. Supply `DATABASE_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_REDIRECT_URI`, and `ALLOWED_EMAILS` when prompted.
4. Deploy and wait for `/api/health` to return status `ok`.
5. Verify that an unauthenticated browser is redirected to `/login`, an allowlisted account can sign in, and a non-allowlisted account is denied.

The free Render web service may spin down after inactivity. Neon PostgreSQL, not the Render container filesystem, stores the register. Free-tier availability, compute quotas, connection limits and retention are subject to provider terms and can change.

## 4. GitHub Actions machine ingestion

The NiFi assessment workflow can submit only its normalised `vulnerability-findings.json` to the dashboard after all scanner and evidence-generation checks pass. It does not send source code, raw scanner output, the SBOM, or secret-detection matches.

1. Generate a high-entropy random token locally (at least 32 random bytes). Do not paste it into chat, a GitHub issue, or the repository.
2. Add it to Render as `EOSA_INGEST_TOKEN`, then redeploy the service.
3. Add two repository Actions secrets:
   - `EOSA_INGEST_URL`: `https://eosa-dashboard.onrender.com/api/assessments/ingest/github`
   - `EOSA_INGEST_TOKEN`: the same token configured in Render.
4. Run the NiFi Assurance Assessment workflow manually. A successful assessment will POST the normalised findings document over HTTPS.

The endpoint uses a dedicated bearer token, separate from Google browser login. It enforces a 25 MiB request limit, validates the envelope and source commit, compares tokens in constant time, and stores a SHA-256 payload fingerprint for idempotent retries. Repeating the exact same assessment returns `already_ingested`; reusing an assessment ID with different content returns HTTP 409. Rotate the token in both Render and GitHub if it is exposed.

Render's free service may be asleep when GitHub calls it. The workflow retries transient connection and HTTP failures; if the service remains unavailable, the workflow fails rather than silently treating the submission as successful. The assessment artifact remains available for manual recovery.

This endpoint still writes to the existing single-tenant register. It does not provide tenant isolation, per-customer tokens, RBAC, immutable event storage, or production-grade audit controls. Do not send confidential customer or employer findings to this prototype.

## 5. Local development

For local-only development, set `AUTH_DISABLED=true` and omit OIDC settings. Bind Uvicorn to `127.0.0.1` only. Never use this mode on a public or shared network.

Without `DATABASE_URL`, the app uses a local SQLite file under `EOSA_DATA_DIR` (default `./data`). With `DATABASE_URL`, it uses PostgreSQL. The dashboard tests use an isolated temporary SQLite database.

## 6. Data and operational controls

- The application creates its initial register table at startup; formal versioned database migrations are not yet implemented.
- Back up the Neon database and test restoration before importing customer evidence.
- Do not mix public demonstration findings and confidential customer findings in this deployment.
- This is single-tenant and allowlisted. It does not yet implement multiple customer tenants, granular roles, event signing, rate limiting, or independent security review.
- Render's free service is not an availability commitment. Use paid always-on hosting and a documented backup/restore process before customer production use.
- No automatic migration of an existing JSON register is included. Keep the original JSON register as a protected backup; a separate validated migration utility is still required.
\n## Module-level vulnerability impact\n\nThe unified NiFi assessment submits both `vulnerability-findings.json` and `vulnerability-impact.json` to the same authenticated ingestion endpoint. The latter is optional for backward compatibility with older workflow clients. The API attaches module-impact evidence to the corresponding existing finding records; it does not create a separate dashboard or replace the scanner observation history. Dashboard finding details show the affected module(s), Maven scope, dependency depth and selected dependency path(s). Findings without a graph match remain unresolved, and non-Maven findings remain visible as outside the Maven graph scope.\n

## Deployment status — 2026-12-29

This is a retained Render + Neon demonstration runbook, not the current active deployment guide. The active EOSA API/dashboard is deployed on K3s and uses the existing PostgreSQL service in namespace `eosa-postgres`; see [`../../deploy/k3s/README.md`](../../deploy/k3s/README.md) and [`k3s-postgres-migration.md`](k3s-postgres-migration.md). Do not infer that Render/Neon is the active production data plane. Keep this document for historical/demo deployments and do not use it to configure current compatibility dispatch.