# EOSA API and PostgreSQL on K3s

EOSA reuses the PostgreSQL instance already running in K3s. Do not create a
second PostgreSQL StatefulSet or PVC.

## Existing database

- Namespace: `eosa-postgres`
- StatefulSet/pod: `eosa-postgres` / `eosa-postgres-0`
- Service: `eosa-postgres` (ClusterIP, port 5432)
- PVC: `eosa-postgres-data` (10Gi, Bound, local-path)
- Database: `eosa`
- Configured role: `eosa_admin`
- PostgreSQL: 18.7
- Existing Secret: `eosa-postgres-secret`, keys `POSTGRES_USER`,
  `POSTGRES_PASSWORD`, `POSTGRES_DB`

The service DNS is
`eosa-postgres.eosa-postgres.svc.cluster.local:5432`. Do not print, copy into
Git, rotate, or recreate the existing database Secret. The API reads its
individual Secret keys and constructs the SQLAlchemy connection URL at runtime.

Before production ingestion, verify whether `eosa_admin` is a superuser. If
it is, create a dedicated least-privilege application role and update the API
Secret references deliberately. Do not run the dashboard as a PostgreSQL
superuser.

## API implementation

The API is the existing FastAPI application in `dashboard/app.py`; it also
serves the dashboard UI. It already provides authenticated endpoints for
findings/impact ingestion and chunked dependency-graph ingestion. This K3s
deployment runs that same application, not a second implementation.

The image is built from `dashboard/Dockerfile` and published to GHCR by
`.github/workflows/publish-eosa-api.yml` on relevant pushes to `main`.
The package must be made public in GitHub Packages before a cluster without
GHCR credentials can pull it. Alternatively, configure an imagePullSecret and
add it to the Deployment.

## Deploy

Create the API authentication Secret in namespace `eosa-api` after the
namespace exists. Values must be supplied securely on the node; never commit
them to this repository or paste them into chat:

- `SESSION_SECRET`: long random session signing secret
- `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`: Google OAuth credentials
- `OIDC_REDIRECT_URI`: HTTPS callback URL ending in `/auth/callback`
- `ALLOWED_EMAILS`: comma-separated authorised dashboard email addresses
- `EOSA_INGEST_TOKEN`: long random machine-ingestion bearer token

Example command shape (replace placeholders locally; do not use these literal
placeholder strings as credentials):

```bash
sudo kubectl create namespace eosa-api
sudo kubectl create secret generic eosa-api-auth-secret -n eosa-api \
  --from-literal=SESSION_SECRET='<generated-session-secret>' \
  --from-literal=OIDC_CLIENT_ID='<google-client-id>' \
  --from-literal=OIDC_CLIENT_SECRET='<google-client-secret>' \
  --from-literal=OIDC_REDIRECT_URI='https://<api-host>/auth/callback' \
  --from-literal=ALLOWED_EMAILS='<authorised-email-addresses>' \
  --from-literal=EOSA_INGEST_TOKEN='<generated-ingestion-token>'
```

The manifest also declares the namespace, so the separate namespace command
is only needed before creating the Secret.

Kubernetes Secrets are namespace-scoped. Copy the existing PostgreSQL Secret
into the API namespace without displaying its values:

```bash
sudo kubectl get secret eosa-postgres-secret -n eosa-postgres -o json \
  | jq '{apiVersion,kind,metadata:{name:"eosa-postgres-secret",namespace:"eosa-api"},type,data}' \
  | sudo kubectl apply -f -
```

This creates a second Kubernetes Secret object containing the same credentials;
it does not alter the original Secret or PostgreSQL instance.

After the GHCR image is published and pull access is configured:

```bash
sudo kubectl apply -f deploy/k3s/eosa-api.yaml
sudo kubectl rollout status deployment/eosa-api -n eosa-api
sudo kubectl get pods,svc -n eosa-api
sudo kubectl logs deployment/eosa-api -n eosa-api --tail=100
```

The Service is intentionally ClusterIP-only. Do not expose PostgreSQL. Before
configuring GitHub Actions, put the API behind an HTTPS ingress/tunnel and
configure the matching Google OAuth redirect URI. No public ingress hostname
is assumed by this manifest.

For an internal smoke test, port-forward the API Service:

```bash
sudo kubectl port-forward -n eosa-api svc/eosa-api 8080:80
curl -fsS http://127.0.0.1:8080/api/health
```

The health endpoint should report PostgreSQL as the active database. A health
response alone does not prove that ingestion works; complete the authenticated
findings and graph upload tests before running the full NiFi assessment.

## Data flow

```text
NiFi repository push
  -> repository_dispatch to the EOSA repository
  -> EOSA Unified NiFi Assessment workflow (runs in the EOSA repository)
  -> HTTPS EOSA ingestion endpoints
  -> eosa-api Service in K3s
  -> existing eosa-postgres Service
  -> PostgreSQL database eosa
  -> dashboard UI and graph/remediation APIs
```

The unified assessment workflow is defined in the EOSA repository at
`.github/workflows/eosa-unified-assessment.yml`. The NiFi repository only
dispatches the source commit to that workflow; it does not execute the unified
assessment workflow itself.

Therefore configure `EOSA_INGEST_URL` and `EOSA_INGEST_TOKEN` as Actions
secrets in the **enterprise-open-source-assurance repository**, because that
is where the unified assessment workflow runs. Do not put these secrets in the
NiFi repository for this ingestion path. The URL must end with
`/api/assessments/ingest/github`; graph chunks and finalization use the
corresponding `/api/graphs/ingest/github/chunk` and
`/api/graphs/ingest/github/finalize` paths.

GitHub Actions must POST to the EOSA API, never connect directly to PostgreSQL.

## Storage and backup

The existing database PVC is 10Gi on `local-path`. Its actual free space must
be checked before loading the full NiFi assessment. Local-path storage is
node-local, not replicated, and not an independent backup. Do not delete or
recreate the existing PVC or PV. Set its PV reclaim policy to `Retain` and
establish off-node backups.


## Current compatibility execution topology — 2026-12-29

The API/dashboard deployment described above is active, but compatibility worker deployment instructions from the former K3s dispatcher model are not part of normal operations. The API dispatches `.github/workflows/compatibility-validation.yml` through a GitHub App; a GitHub-hosted runner builds and runs the worker container. Keep the `eosa-worker-dispatcher` Deployment at zero replicas. Do not apply the legacy worker dispatcher manifest or create K3s Jobs for routine compatibility validation. GitHub Actions calls the API over HTTPS; only the API connects to the existing PostgreSQL service. The API and worker images are published separately, and the Actions workflow builds the worker Dockerfile for execution.