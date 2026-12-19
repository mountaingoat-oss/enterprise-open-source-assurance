# Fresh EOSA bootstrap on K3s PostgreSQL

## Objective

Create the sole EOSA data store in K3s and populate it by running a new unified
assessment against the NiFi repository. There is no external database migration
or restore step.

## Target architecture

```text
NiFi repository
  -> GitHub Actions unified assessment
  -> authenticated HTTPS EOSA ingestion API in K3s
  -> PostgreSQL ClusterIP Service in K3s
  -> EOSA dashboard / graph explorer / remediation workspace
```

GitHub Actions sends assessment payloads to the application API, never to
PostgreSQL directly. PostgreSQL remains private to the cluster.

## Phases

### 1. Prepare storage and PostgreSQL

1. Inspect EC2 disk capacity, free space and the local-path backing directory.
2. Confirm the PVC request fits without jeopardizing the existing NiFi PVC.
3. Create the `eosa-postgres-secret` locally; never commit credentials.
4. Apply `deploy/k3s/postgres.yaml`.
5. Verify the StatefulSet, PVC, readiness probe and PostgreSQL version.
6. Set the bound PV reclaim policy to `Retain`.

Local-path storage is node-local. A node or EBS loss can destroy this database
volume; establish off-node backups because this is the sole EOSA database.

### 2. Deploy the EOSA API in K3s

1. Build the dashboard image from the repository's `dashboard/Dockerfile`.
2. Publish it to a container registry accessible by K3s.
3. Deploy the dashboard/API into namespace `eosa`.
4. Configure its database URL for
   `eosa-postgres.eosa.svc.cluster.local:5432`, database `eosa`.
5. Store database credentials, OIDC secrets and ingestion token in Kubernetes
   Secrets, not manifests or source control.
6. Verify startup schema initialization and `/api/health` from inside the
   cluster.

The API deployment, service and ingress resources still need to be implemented
and validated; the PostgreSQL manifest alone does not complete this phase.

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
4. Configure K3s as the single write target; do not dual-write.

### 5. Run a fresh unified assessment

Trigger the full unified assessment from the NiFi repository after the K3s API
is reachable. Do not run only the vulnerability scan or graph collector in
isolation: the new database needs the integrated assessment payloads.

The run should generate and ingest:
- Maven dependency graph and module inventory;
- SBOM and vulnerability assessment;
- vulnerability-to-resolved-dependency correlation;
- module impact and finding records;
- assessment metadata and source commit.

The workflow must POST these records to the EOSA API. The API validates and
persists them in K3s PostgreSQL.

### 6. Validate

Verify the new assessment in both PostgreSQL and the dashboard:

- A new assessment ID and expected NiFi source commit.
- 720 modules represented in the graph.
- Expected graph node and edge counts for that run.
- Findings and vulnerability records reconcile to the generated SBOM.
- Module-level dependency details match the selected module.
- Graph explorer, finding pagination, remediation views and detail endpoints
  return consistent data.
- Re-running the same assessment is idempotent, and interrupted upload recovery
  works.

Use the generated run artifacts as the baseline for that assessment.

## Current implementation status

- PostgreSQL StatefulSet, PVC and internal ClusterIP Service are defined in
  `deploy/k3s/postgres.yaml`.
- Fresh-assessment bootstrap instructions are documented here.
- EOSA API deployment, secure HTTPS ingress, workflow endpoint configuration
  and end-to-end assessment validation remain outstanding.
