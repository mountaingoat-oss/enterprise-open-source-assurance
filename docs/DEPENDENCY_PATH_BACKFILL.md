# Historical dependency-path read-model backfill

Historical dependency-path rebuilds must run in a Kubernetes Job, not inside the EOSA API request process. The API endpoint `POST /api/graphs/normalized/ingest/backfill` now returns HTTP 410 to prevent a synchronous rebuild from blocking API health probes.

The Job uses the same `rebuild_dependency_path_read_model` implementation as normal inventory and normalized-graph finalization. It opens its own database connection and performs one assessment rebuild in one transaction. A failed Job does not affect the API container.

## Run one assessment

Use the API image already deployed in the cluster, or another explicitly validated API image containing the CLI and Job manifest. Do not use an unverified image tag.

```bash
export API_IMAGE="ghcr.io/mountaingoat-oss/enterprise-open-source-assurance:<validated-image-tag>"
export ASSESSMENT_ID="<assessment-id>"

envsubst < deploy/k3s/eosa-dependency-path-backfill-job.yaml |
  sudo kubectl apply -f -

sudo kubectl -n eosa-api wait \
  --for=condition=complete job/eosa-dependency-path-backfill \
  --timeout=6h
```

If the Job fails, inspect its logs and status before retrying:

```bash
sudo kubectl -n eosa-api logs job/eosa-dependency-path-backfill
sudo kubectl -n eosa-api describe job eosa-dependency-path-backfill
```

After collecting the result, remove the completed Job before running another assessment because the manifest intentionally uses a stable Job name:

```bash
sudo kubectl -n eosa-api delete job eosa-dependency-path-backfill
```

## Operational constraints

- Run one assessment at a time. Do not launch a bulk historical backfill.
- The Job has `backoffLimit: 0`; failures require inspection before retry.
- The Job is bounded by a six-hour active deadline and is automatically garbage-collected one day after completion.
- Database credentials are read from the existing `eosa-postgres-secret`. No ingestion token or OIDC secret is required by the Job.
- The Job uses the API image and imports the canonical rebuild function. It does not start Uvicorn or expose an HTTP endpoint.
- The rebuild currently loads normalized graph documents into memory and rebuilds all packages for the assessment in one database transaction. Isolating it protects API availability, but it does not yet make the rebuild incremental or eliminate database/memory pressure. Monitor Job memory, database load, and duration before processing additional assessments.
- Verify dependency-path results for representative packages after completion before proceeding to another historical assessment.
