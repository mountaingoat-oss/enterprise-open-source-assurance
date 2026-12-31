# Dependency-path read-model rebuild Job

## Operating decision

After the unified assessment workflow has finalized every normalized ecosystem graph, `scripts/ingest_normalized_dependency_graph.py` requests an asynchronous rebuild through `POST /api/graphs/normalized/ingest/backfill`. The API validates the assessment and graph source commits, then creates one uniquely named Kubernetes Job in `eosa-api`. The API request does not execute the expensive rebuild.

The API service account needs the least-privilege Role and RoleBinding in `deploy/k3s/eosa-dependency-path-job-rbac.yaml`. Apply it once:

```bash
sudo kubectl apply -f deploy/k3s/eosa-dependency-path-job-rbac.yaml
```

The API records the requested generation in `dependency_path_builds`; the Job updates it to `running` and `ready` after the database transaction and package-coverage verification complete. Authenticated users can inspect status at `GET /api/assessments/{assessment_id}/dependency-path-status`.

## What the Job does

The Job runs `scripts.remediation.dependency_path_backfill` from the selected API image. The CLI opens its own database connection and invokes the canonical `rebuild_dependency_path_read_model` implementation for one assessment. It does not start Uvicorn or expose an HTTP endpoint.

The rebuild:
- loads the normalized dependency graph snapshots and canonical package associations for the assessment;
- computes occurrence paths and transitive descendants;
- replaces the derived dependency-path rows for that assessment; and
- commits the rebuilt read model in one database transaction.

The source assessment documents and normalized graph snapshots remain the evidence source; the dependency-path table is derived data.

## Manual recovery / historical assessment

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

The legacy one-off manifest remains available for operator recovery. Its fixed Job name means delete the completed Job before applying it for another assessment:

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

