# EOSA PostgreSQL on K3s

This directory deploys a fresh EOSA PostgreSQL database as a single-replica
StatefulSet. The Service is deliberately ClusterIP-only: never expose port 5432
publicly.

## Prerequisites

- A healthy K3s node with sufficient free persistent disk space.
- The `local-path` StorageClass.
- Confirm disk capacity and the local-path backing directory before applying the PVC.
- A backup plan for the node's EBS volume. Local-path storage is node-local and
  is not resilient to node or disk loss.

## Create database credentials

Create a strong, unique password locally. Do not commit the Secret or paste its
value into chat. Prefer a protected temporary file or a secret manager; shell
history can retain literal command arguments.

```bash
sudo kubectl create namespace eosa
sudo kubectl create secret generic eosa-postgres-secret -n eosa \
  --from-literal=username=eosa_app \
  --from-literal=password='<GENERATE-AND-INSERT-LOCALLY>'
```

## Deploy and validate PostgreSQL

```bash
sudo kubectl apply -f deploy/k3s/postgres.yaml
sudo kubectl rollout status statefulset/eosa-postgres -n eosa --timeout=180s
sudo kubectl get pods,pvc,svc -n eosa
sudo kubectl exec -n eosa eosa-postgres-0 -- sh -c \
  'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

The in-cluster database host is
`eosa-postgres.eosa.svc.cluster.local:5432`, database `eosa`.
The Service is not reachable directly from Render or GitHub-hosted runners.
Do not change it to NodePort or LoadBalancer and do not open EC2 port 5432
to the internet.

## Populate EOSA data by running an assessment

This is a fresh-database bootstrap, not a Neon data migration. Do not use
`pg_dump` or `pg_restore` for the initial population.

1. Deploy the EOSA dashboard/API into K3s and configure its database URL to the
   internal PostgreSQL Service.
2. Expose only the authenticated dashboard/ingestion API through HTTPS. GitHub
   Actions must not be given direct PostgreSQL access.
3. Configure the unified NiFi assessment workflow to send its graph and
   assessment payloads to that K3s API endpoint, using a dedicated ingestion
   token stored as a GitHub Actions secret.
4. Run the full unified assessment from the NiFi repository. It must include
   dependency graph generation, SBOM/vulnerability assessment, and the finding
   and module-impact payloads supported by the workflow.
5. Verify the assessment ID, source commit, 720 modules, graph nodes/edges,
   findings and module mappings in the K3s database and dashboard before
   considering the new environment authoritative.

Do not point the workflow at the K3s PostgreSQL service itself. The workflow
must POST to the EOSA ingestion API; the API owns schema creation, validation,
idempotency and database writes.

## Cutover and rollback

Keep Neon untouched during bootstrap. Do not dual-write. After a complete
assessment and dashboard validation, update the production workflow endpoint
and treat K3s as the new write target. Keep Neon available as a historical
reference/rollback source until the new environment is proven stable.

## Storage warning

The current local-path provisioner stores PVC data on the node's local
filesystem. It survives pod replacement but is not a replicated database or
independent backup. Do not delete the PVC or PV. Set the PV reclaim policy to
`Retain` after provisioning and establish off-node backups before relying on
this as the only copy.
