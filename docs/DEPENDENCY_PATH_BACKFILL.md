# Dependency-path read-model rebuild Job

## Operating decision

Dependency-path read-model rebuilds are run explicitly through the one-off Kubernetes Job in this repository. There is **no automatic queue, controller, dispatcher integration, or per-assessment Job orchestration**. Completion of normalized graph ingestion does not automatically launch a rebuild.

The expensive rebuild is deliberately kept out of API request finalization to avoid repeating the long-running request path that previously contributed to API instability. After all normalized graph ecosystems for an assessment have been ingested, an operator runs the Job below.

The API endpoint `POST /api/graphs/normalized/ingest/backfill` returns HTTP 410; it must not be used to start a synchronous rebuild through an API request.

## What the Job does

The Job runs `scripts.remediation.dependency_path_backfill` from the selected API image. The CLI opens its own database connection and invokes the canonical `rebuild_dependency_path_read_model` implementation for one assessment. It does not start Uvicorn or expose an HTTP endpoint.

The rebuild:
- loads the normalized dependency graph snapshots and canonical package associations for the assessment;
- computes occurrence paths and transitive descendants;
- replaces the derived dependency-path rows for that assessment; and
- commits the rebuilt read model in one database transaction.

The source assessment documents and normalized graph snapshots remain the evidence source; the dependency-path table is derived data.

## Run one assessment

Use an API image that contains the Job CLI and the current rebuild implementation. Prefer the API image already deployed in the cluster. Do not use an unverified image tag.

```bash
export API_IMAGE="ghcr.io/mountaingoat-oss/enterprise-open-source-assurance:<validated-image-tag>"
export ASSESSMENT_ID="<assessment-id>"

envsubst < deploy/k3s/eosa-dependency-path-backfill-job.yaml |
  sudo kubectl apply -f -

sudo kubectl -n eosa-api wait \
  --for=condition=complete job/eosa-dependency-path-backfill \
  --timeout=6h
```

Inspect the Job logs and terminal state:

```bash
sudo kubectl -n eosa-api logs job/eosa-dependency-path-backfill
sudo kubectl -n eosa-api describe job eosa-dependency-path-backfill
```

A successful run should log that all packages were processed and that the backfill transaction committed. Verify representative package dependency-path API responses and dashboard results before considering the assessment complete.

## Running another assessment

The manifest intentionally uses the stable Job name `eosa-dependency-path-backfill`. Delete the completed Job before applying it for another assessment:

```bash
sudo kubectl -n eosa-api delete job eosa-dependency-path-backfill
```

Then set the next `ASSESSMENT_ID` and apply the manifest again. Run **one assessment at a time**. Do not run concurrent or bulk historical backfills with this manifest.

## Operational constraints

- `backoffLimit: 0`: inspect failures before retrying; the Job will not automatically retry a failed pod.
- `activeDeadlineSeconds: 21600`: the Job has a six-hour active deadline.
- `ttlSecondsAfterFinished: 86400`: Kubernetes may garbage-collect the Job one day after completion; collect logs/status needed for the audit before then.
- Database credentials come from the existing `eosa-postgres-secret`. No ingestion token or OIDC secret is required by the Job.
- The Job uses the API image and the existing database. Do not create another PostgreSQL instance or PVC.
- The rebuild loads normalized graph documents into memory and rebuilds all packages for one assessment in a single transaction. The Job isolates this workload from the API request process, but does not make the operation incremental or remove database/memory pressure.
- Monitor Job duration, memory, and database load. Stop and investigate if resource use becomes abnormal.
- A completed Job is not, by itself, proof that every UI/API result is semantically correct; validate representative package paths and reconciliation counts.

