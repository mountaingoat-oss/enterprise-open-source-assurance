# EOSA Dashboard v0.1

## Purpose

Provide a browser-based interface for the customer-owned finding register. Assessment execution remains independent: scanners and the evidence builder continue to produce immutable assessment artifacts; an operator imports the resulting `vulnerability-findings.json` into the dashboard.

## Architecture

- FastAPI application exposes a small JSON API and serves a static browser UI.
- SQLite stores the complete register document in one row. Mutations use SQLite transactions with `BEGIN IMMEDIATE`, avoiding concurrent lost updates for the single-instance deployment.
- Existing `scripts/finding_register.py` functions remain the source of truth for finding identity, transition validation, event creation and report rendering.
- The database lives in `EOSA_DATA_DIR` (default `./data`); mount this directory on persistent storage.
- The API returns findings and their event histories; the UI never writes the database directly.

## Local run

From the repository root:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r dashboard/requirements.txt
uvicorn dashboard.app:app --reload
```

Open `http://127.0.0.1:8000`.

## Container run

```bash
docker build -f dashboard/Dockerfile -t eosa-dashboard .
docker run --rm -p 8000:8000 -v eosa-data:/data eosa-dashboard
```

The volume contains the register database. Back it up using a SQLite-consistent backup procedure; do not treat the container filesystem as durable.

## First-version capabilities

- Import an assessment's `vulnerability-findings.json` with assessment ID and source commit.
- View totals, disposition and remediation summaries.
- Search and filter persistent findings.
- Record reviewer disposition and remediation progress with rationale and evidence references.
- Inspect observation, decision and remediation history.
- Export the current register as Markdown.

The import operation preserves prior decisions and remediation events. A finding absent from the latest scan remains in the register and is marked not observed; it is not closed automatically.

## Security and production boundary

This is a single-tenant local prototype, **not safe to expose to an untrusted network**. Version 0.1 has no authentication, authorisation, CSRF protection, tenant isolation, authenticated reviewer identity, event signing or evidence-reference verification. The reviewer and owner fields are operator-entered claims, not verified identities. Run it only on localhost or a trusted isolated network.

Before enterprise deployment: add OIDC authentication, role-based authorisation, CSRF protection for browser mutations, audit-event integrity controls, PostgreSQL migrations, tenant/project boundaries, secret management, backup/restore testing, TLS termination and security testing. Use one application instance until moving to PostgreSQL and adding coordinated multi-instance deployment.

## Data migration

The application starts with an empty register. Existing JSON registers are not automatically imported in this release. A future migration command should validate the v0.2 register schema, import it transactionally and retain the original file as a backup.
