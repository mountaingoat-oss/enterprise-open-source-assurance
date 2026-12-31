# Dependency-path read-model rebuild Job

## Operating decision

New normalized graph ingestion automatically queues a dependency-path rebuild after every ecosystem graph declared by the ingestion request has been published. The existing dispatcher claims the durable queue entry and creates a Kubernetes Job in the `eosa-api` namespace. The Job runs the canonical backfill CLI outside the API request process.

The expected ecosystem set is sent by `scripts/ingest_normalized_dependency_graph.py` from the complete set of normalized graph files being uploaded in that workflow run. Discovery-only or unsupported ecosystems are not included unless a normalized graph is actually produced for them. A partial graph upload does not enqueue work.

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

## Automatic orchestration and recovery

- The API persists one queue row per assessment. The expected ecosystem set is immutable for that assessment.
- Graph finalization marks the queue row ready only when all expected ecosystems have a published normalized graph.
- The dispatcher claims queued rows using PostgreSQL row locking and creates a uniquely named Job in `eosa-api`.
- The Job marks the queue row complete in the same transaction as the read-model rebuild.
- A failed Kubernetes Job is reconciled by the dispatcher and returned to the queue for retry. Inspect Job logs before allowing repeated retries.
- Inventory finalization no longer performs the expensive rebuild synchronously.
- The manual backfill manifest remains available for historical recovery and operator-directed repair.
