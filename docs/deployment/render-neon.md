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

## 4. Local development

For local-only development, set `AUTH_DISABLED=true` and omit OIDC settings. Bind Uvicorn to `127.0.0.1` only. Never use this mode on a public or shared network.

Without `DATABASE_URL`, the app uses a local SQLite file under `EOSA_DATA_DIR` (default `./data`). With `DATABASE_URL`, it uses PostgreSQL. The dashboard tests use an isolated temporary SQLite database.

## 5. Data and operational controls

- The application creates its initial register table at startup; formal versioned database migrations are not yet implemented.
- Back up the Neon database and test restoration before importing customer evidence.
- Do not mix public demonstration findings and confidential customer findings in this deployment.
- This is single-tenant and allowlisted. It does not yet implement multiple customer tenants, granular roles, event signing, rate limiting, or independent security review.
- Render's free service is not an availability commitment. Use paid always-on hosting and a documented backup/restore process before customer production use.
- No automatic migration of an existing JSON register is included. Keep the original JSON register as a protected backup; a separate validated migration utility is still required.
