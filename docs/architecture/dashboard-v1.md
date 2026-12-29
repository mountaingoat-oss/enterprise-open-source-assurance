# EOSA Dashboard v0.2

## Purpose and trust boundary

The dashboard is a single-tenant web interface for a customer-owned finding register. Assessment execution remains separate: scanners and the evidence builder produce assessment artifacts; an operator imports `vulnerability-findings.json`. The dashboard records human disposition and remediation events.

This release supports local SQLite development and PostgreSQL deployment. The Render + Neon deployment is a private demonstration environment, not a production multi-tenant service.

## Architecture

- FastAPI serves the browser UI and JSON API.
- SQLAlchemy provides a database boundary: SQLite locally, PostgreSQL when `DATABASE_URL` is set.
- Neon PostgreSQL stores the persistent register in hosted deployments; Render container files are not used for durable state.
- Existing `scripts/finding_register.py` functions remain authoritative for finding identity, transition validation, event creation and Markdown reporting.
- PostgreSQL writes lock the single register row within a transaction to avoid concurrent lost updates in the single-tenant service.
- Google OpenID Connect authenticates users. Access is restricted to verified email addresses in `ALLOWED_EMAILS`. Authenticated email is recorded as reviewer.
- Same-origin checks protect state-changing browser requests; session cookies are signed, HttpOnly (Starlette default), SameSite=Lax and Secure in hosted mode.

## Local run

For local development only, set `AUTH_DISABLED=true` and bind to loopback:

```powershell
$env:AUTH_DISABLED="true"
pip install -r dashboard/requirements.txt
uvicorn dashboard.app:app --host 127.0.0.1 --port 8000 --reload
```

Open `http://127.0.0.1:8000`. Without `DATABASE_URL`, local SQLite data is stored under `EOSA_DATA_DIR` (default `./data`).

Never set `AUTH_DISABLED=true` on a public deployment.

## Hosted deployment

See [Render + Neon deployment instructions](../deployment/render-neon.md). The repository root contains `render.yaml`; it creates a Render free web service. Create Neon PostgreSQL and Google OAuth credentials separately and configure the prompted secrets.

Required hosted environment variables:
- `DATABASE_URL`
- `SESSION_SECRET`
- `OIDC_CLIENT_ID`
- `OIDC_CLIENT_SECRET`
- `OIDC_REDIRECT_URI`
- `ALLOWED_EMAILS`
- `AUTH_DISABLED=false`

The app fails at startup if private-mode authentication settings are missing. `/api/health` is intentionally unauthenticated for provider health checks; application data and write APIs require an authenticated session.

## Capabilities

- Import assessment observations with assessment ID and source commit.
- View summary counts, searchable findings and status filters.
- Record disposition decisions with authenticated reviewer identity, rationale and evidence references.
- Record remediation progress with owner, rationale and evidence references.
- Inspect observation, decision and remediation history.
- Export the current register as Markdown.

Absence from a later assessment does not automatically close a finding. Disposition and remediation remain separate dimensions.

## Security limitations

This release is **not production-ready for confidential customer evidence**:
- Single tenant and one permission level; all allowlisted accounts can read and modify all records.
- Google OIDC email allowlisting is not enterprise federation, SCIM, or fine-grained RBAC.
- No versioned database migration framework or automated legacy JSON-register migration.
- No cryptographic event signing, independent immutable audit store, rate limiting, or formal security assessment.
- No automated evidence-reference resolution or validation.
- Render free services can sleep and are not an availability commitment.

Before customer production use, implement tenant/project boundaries, role-based access, formal migrations, backup/restore tests, audit integrity controls, rate limiting, operational monitoring, and independent security testing. Do not import confidential customer findings into the demo environment before that review.
\n## Module-impact enrichment\n\nThe GitHub Actions ingestion envelope may include `impact_document`, the JSON output from `scripts/vulnerability_impact.py`. The API correlates each impact record to the existing finding ID (same ecosystem, package name, exact scanner-reported version and advisory identity), then appends the graph result to that finding as `latest_module_impact` and `module_impact_history`. This does not create a second finding or a second dashboard. Existing finding dispositions, remediation state and observation history remain unchanged.\n\nThe dashboard finding table shows the module-match status/count. The finding detail drawer displays impacted module names, scope, depth and selected dependency paths. Unmatched and non-Maven findings are retained with their explicit status/reason. Dependency presence is not a reachability or exploitability verdict.\n

## Supersession and current dashboard role — 2026-12-29

This page describes the earlier single-tenant finding-register dashboard. It remains useful as a historical component record, but it is not a complete description of the current platform. The current dashboard/API includes assessment-scoped canonical inventory, vulnerability/advisory read models, persisted dependency graph snapshots and Graph Explorer, Remediation Intelligence, candidate version discovery, compatibility job lifecycle, structured gate evidence and result display. PostgreSQL in K3s is the active persistence store; the Render + Neon instructions are a separate historical/demo deployment path, not the active production topology. Compatibility execution is dispatched to GitHub Actions, not performed by this dashboard process.