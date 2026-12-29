# Fresh EOSA bootstrap on the existing K3s PostgreSQL

## Objective

Use the PostgreSQL instance already running in K3s as the sole EOSA database.
Populate it by running a new unified assessment against the NiFi repository.
There is no external database migration or restore step, and no second
PostgreSQL instance should be deployed.

## Existing K3s PostgreSQL

The cluster inspection confirmed:

- Namespace: `eosa-postgres`
- StatefulSet: `eosa-postgres`, 1/1 pod running
- Service: `eosa-postgres`, ClusterIP on 5432
- PVC: `eosa-postgres-data`, Bound, 10Gi, local-path

Service DNS:
`eosa-postgres.eosa-postgres.svc.cluster.local:5432`

Verified database configuration:

- Database: `eosa`
- Runtime role: `eosa_admin`
- PostgreSQL: `18.7` (Alpine build)
- Secret: `eosa-postgres-secret` in namespace `eosa-postgres`
- Secret keys referenced by the StatefulSet: `POSTGRES_USER`,
  `POSTGRES_PASSWORD`, `POSTGRES_DB`

The password value has not been read or exposed. Preserve this Secret and
reuse its existing credentials; do not rotate or recreate it as part of this
integration.

## Target architecture

```text
NiFi repository
  -> GitHub Actions unified assessment
  -> authenticated HTTPS EOSA ingestion API in K3s
  -> existing PostgreSQL Service in namespace eosa-postgres
  -> EOSA dashboard / graph explorer / remediation workspace
```

GitHub Actions sends assessment payloads to the application API, never to
PostgreSQL directly. PostgreSQL remains private to the cluster.

## Phases

### 1. Inspect and prepare the existing database

1. Inspect the existing StatefulSet env vars and Secret references without
   printing Secret data.
2. Confirm the database name, application role and required schema privileges.
3. Check actual free space on the 10Gi PVC and node filesystem. The first
   `df` attempt reported the container root filesystem rather than clearly
   identifying the PVC mount, so PVC free space is not yet verified.
4. Do not recreate the StatefulSet, Service, PVC or PV.
5. Set the bound PV reclaim policy to `Retain` and establish off-node backups.

The local-path volume is node-local. Node/EBS loss can destroy the database
volume; backups are required.

### 2. Deploy the EOSA API in K3s

1. Build the dashboard image from the repository's `dashboard/Dockerfile`.
2. Publish it to a container registry accessible by K3s.
3. Deploy the dashboard/API into K3s (preferably namespace `eosa`).
4. Configure its database URL to the existing service:
   `eosa-postgres.eosa-postgres.svc.cluster.local:5432`.
5. Configure database `eosa` and the verified existing role `eosa_admin` using
   the existing Secret. Before production use, verify whether `eosa_admin` has
   only the privileges EOSA requires; if it is a superuser, create a separate
   least-privilege application role and store its credentials in a new
   Kubernetes Secret. Keep OIDC secrets and the ingestion token in Kubernetes
   Secrets, not manifests or source control.
6. Verify startup schema initialization and `/api/health` from inside the
   cluster.

The API Deployment/Service resources and secure ingress still need to be
implemented and validated.

### 3. Expose the ingestion API securely

Provide an HTTPS endpoint for the dashboard and GitHub-hosted Actions runner.
Use authenticated ingress (for example, Cloudflare Tunnel where an appropriate
domain is available). Do not expose PostgreSQL port 5432, and do not assume a
ClusterIP is reachable from GitHub-hosted runners.

### 4. Configure assessment ingestion

1. Inspect the unified NiFi assessment workflow and identify every dashboard
   ingestion URL and authentication secret it uses.
2. Add/update GitHub Actions secrets for the K3s API base URL and ingestion
   token.
3. Ensure the workflow sends graph upload/finalization, SBOM/vulnerability
   findings, and module-impact data to the K3s API.
4. Configure K3s PostgreSQL as the sole write target; do not dual-write.

### 5. Run a fresh unified assessment

Trigger the full unified assessment from the NiFi repository after the K3s API
is reachable. The run should generate and ingest:
- Maven dependency graph and module inventory;
- SBOM and vulnerability assessment;
- vulnerability-to-resolved-dependency correlation;
- module impact and finding records;
- assessment metadata and source commit.

The workflow must POST these records to the EOSA API. The API validates and
persists them in the existing K3s PostgreSQL database.

### 6. Validate

Verify the new assessment in PostgreSQL and the dashboard:

- A new assessment ID and expected NiFi source commit.
- Expected module inventory, graph nodes and edges.
- Findings reconcile to the generated SBOM.
- Module-level dependency details match the selected module.
- Graph explorer, finding pagination, remediation views and detail endpoints
  return consistent data.
- Re-running the same assessment is idempotent, and interrupted upload
  recovery works.

Use the generated run artifacts as the baseline for that assessment.

## Current implementation status

- Existing PostgreSQL StatefulSet, Service and 10Gi PVC were confirmed running
  in namespace `eosa-postgres`.
- The duplicate PostgreSQL manifest has been removed from this PR.
- Fresh-assessment bootstrap instructions now target the existing service.
- EOSA API deployment, secure HTTPS ingress, workflow endpoint configuration
  and end-to-end assessment validation remain outstanding.


## Current deployment status correction — 2026-12-29

This runbook's original phases describing API deployment and secure ingress as outstanding are historical. The current EOSA API/dashboard runs in K3s namespace `eosa-api` and uses the existing PostgreSQL service/database in namespace `eosa-postgres` (database `eosa`). The API is the only component that connects to PostgreSQL. GitHub-hosted Actions runners call the API over HTTPS; they must never connect directly to PostgreSQL. Compatibility execution is not a K3s worker Job: the API dispatches central GitHub Actions, and the legacy `eosa-worker-dispatcher` in `eosa-workers` remains scaled to zero / rollback-only. Verify live deployment values before applying manifests; prior observations found live memory settings differed from repository YAML.