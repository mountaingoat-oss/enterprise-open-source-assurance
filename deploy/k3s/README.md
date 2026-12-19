# EOSA PostgreSQL on K3s

This directory deploys the EOSA PostgreSQL database as a single-replica StatefulSet.
The service is deliberately ClusterIP-only: do not expose port 5432 publicly.

## Prerequisites

- A healthy K3s node with at least 20 GiB of available persistent disk space.
- The `local-path` StorageClass.
- A reviewed backup plan for the node's EBS volume. The PVC survives pod replacement,
  but local-path storage is not resilient to node or disk loss.
- Confirm the actual disk capacity and free space before applying the 20 GiB claim.

## Create the database credentials

Create a strong, unique password locally. Do not commit the Secret or paste its value
into chat. Run this interactively on the K3s node:

```bash
sudo kubectl create namespace eosa
sudo kubectl create secret generic eosa-postgres-secret -n eosa \
  --from-literal=username=eosa_app \
  --from-literal=password='<GENERATE-AND-INSERT-LOCALLY>'
```

If the namespace already exists, the first command is harmless. Replace the placeholder
with a locally generated secret; shell history may retain commands, so prefer a protected
temporary file or a secret manager for production credentials.

## Deploy

```bash
sudo kubectl apply -f deploy/k3s/postgres.yaml
sudo kubectl rollout status statefulset/eosa-postgres -n eosa --timeout=180s
sudo kubectl get pods,pvc,svc -n eosa
```

The in-cluster connection host is:

`eosa-postgres.eosa.svc.cluster.local:5432`

Use database `eosa` and the Secret credentials. The connection is not reachable from
Render or GitHub-hosted runners directly. Do not change the Service to NodePort or
LoadBalancer and do not open EC2 port 5432 to the internet.

## Initial validation

```bash
sudo kubectl exec -n eosa eosa-postgres-0 -- sh -c \
  'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
sudo kubectl exec -n eosa eosa-postgres-0 -- sh -c \
  'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select version();"'
```

## Backup before importing

Create a logical backup of the source database before migration. The Neon platform
snapshot is not a substitute for a portable `pg_dump`. Restore and validate the dump
before changing any application connection string. Keep Neon unchanged until the
K3s copy is verified.

## Important storage warning

The current K3s local-path provisioner stores PVC data on the node's local filesystem.
It is persistent across pod restarts, but it is not a replicated database or an
independent backup. Do not delete the PVC or its PV. Set the resulting PV reclaim
policy to Retain after provisioning and establish off-node backups before treating
this as the only production copy.
