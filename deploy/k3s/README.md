# EOSA PostgreSQL on K3s

EOSA will reuse the PostgreSQL instance that is already running in K3s.
Do not create a second PostgreSQL StatefulSet or PVC.

## Existing database service

The confirmed cluster resources are:

- Namespace: `eosa-postgres`
- StatefulSet/pod: `eosa-postgres` / `eosa-postgres-0`
- Service: `eosa-postgres` (ClusterIP, port 5432)
- PVC: `eosa-postgres-data` (10Gi, Bound, local-path)

The in-cluster service DNS is:

`eosa-postgres.eosa-postgres.svc.cluster.local:5432`

The database name, application username and Secret reference must be read
from the existing StatefulSet configuration. Do not assume defaults or
recreate/rotate the existing credentials as part of this work.

## Inspect before connecting

Run these commands on the K3s node. They show configuration names/references,
not secret values:

```bash
sudo kubectl get statefulset eosa-postgres -n eosa-postgres -o yaml
sudo kubectl get secrets -n eosa-postgres
sudo kubectl get pvc eosa-postgres-data -n eosa-postgres
```

Do not print or share Secret data. Configure the EOSA API with the existing
database name/user and securely inject the password through a Kubernetes
Secret. If the existing PostgreSQL user does not have the privileges required
by EOSA schema initialization, create a separate least-privilege application
role locally; do not use the PostgreSQL superuser for the dashboard.

## Populate EOSA data by running an assessment

K3s PostgreSQL is the sole EOSA database. Bootstrap it with a fresh unified
assessment; do not import or restore a database from another provider.

1. Deploy the EOSA dashboard/API into K3s and configure its database URL to the
   existing internal PostgreSQL Service.
2. Expose only the authenticated dashboard/ingestion API through HTTPS. GitHub
   Actions must not be given direct PostgreSQL access.
3. Configure the unified NiFi assessment workflow to send graph and assessment
   payloads to that K3s API endpoint, using a dedicated ingestion token stored
   as a GitHub Actions secret.
4. Run the full unified assessment from the NiFi repository. It must include
   dependency graph generation, SBOM/vulnerability assessment, and the finding
   and module-impact payloads supported by the workflow.
5. Verify the assessment ID, source commit, module inventory, graph nodes/edges,
   findings and module mappings in PostgreSQL and the dashboard.

Do not point the workflow at PostgreSQL itself. The workflow must POST to the
EOSA ingestion API; the API owns schema creation, validation, idempotency and
database writes.

## Storage and backup

The existing database PVC is 10Gi on the `local-path` StorageClass. Its
capacity and actual free space must be checked before loading the full NiFi
assessment. Local-path storage is node-local, not replicated, and not an
independent backup. Do not delete or recreate the existing PVC or PV. Set its
PV reclaim policy to `Retain` and establish off-node backups.
