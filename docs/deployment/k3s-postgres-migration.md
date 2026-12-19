# Neon to K3s PostgreSQL migration

## Target

- PostgreSQL runs in the K3s `eosa` namespace as a single-replica StatefulSet.
- Its Service is ClusterIP-only.
- EOSA uses a dedicated application role and the existing SQLAlchemy PostgreSQL
  driver.
- Render is not given direct public access to port 5432.
- Neon remains intact until restore, data validation, application testing and
  rollback checks are complete.

## Migration phases

### 1. Prepare K3s storage and database

1. Inspect the node disk and local-path backing directory.
2. Confirm at least 20 GiB free space before creating the PVC.
3. Create the `eosa-postgres-secret` locally; never commit credentials.
4. Apply `deploy/k3s/postgres.yaml`.
5. Verify the StatefulSet, PVC, readiness probe and PostgreSQL version.
6. Change the PV reclaim policy to `Retain` after the PVC is bound.

The current local-path storage is node-local. A node or EBS loss can destroy the
database volume; off-node backups are mandatory.

### 2. Export Neon

Use a secure terminal session and a PostgreSQL client matching the source server.
Do not paste the Neon connection string into chat or a repository.

```bash
umask 077
export SOURCE_DATABASE_URL='postgresql://...'
pg_dump --format=custom --no-owner --no-acl \
  --dbname="$SOURCE_DATABASE_URL" --file=eosa-neon.dump
unset SOURCE_DATABASE_URL
```

The dump is a logical backup. Keep it outside the Git repository and protect it
as sensitive security evidence.

### 3. Restore to K3s

Copy the dump to the K3s node using a secure transfer. Restore into the new empty
database using the dedicated database owner/bootstrap role:

```bash
pg_restore --list eosa-neon.dump
```

Then restore with `pg_restore --no-owner --no-acl` using a secure connection
from the node. Do not expose PostgreSQL publicly to make this transfer work.
A temporary local port-forward may be used from an authenticated admin session.

### 4. Validate

Compare source and destination:

- Table names and schema definitions.
- Row counts for `graph_snapshots`, `graph_upload_chunks`,
  `register_state`, `finding_records`, `graph_module_snapshots`,
  and `register_metadata`.
- Graph assessment ID, source commit, 720 modules, node count and edge count.
- Finding counts and assessment history.
- PostgreSQL extensions, indexes, constraints and database size.

Known source snapshot baseline from the latest inspection:
- `graph_snapshots`: 1
- `graph_upload_chunks`: 0
- `register_state`: 1
- `finding_records`: 305
- `graph_module_snapshots`: 0
- `register_metadata`: 1

These counts are a baseline, not proof of a valid restore. In particular, the empty
module index must be investigated and backfilled after the restored graph is checked.

### 5. Application cutover

Do not cut Render over to the K3s ClusterIP; it cannot route to that private service.
Preferred final topology is the EOSA dashboard API inside K3s with authenticated
HTTPS ingress for browser and GitHub Actions traffic. A Cloudflare Tunnel is one
possible ingress when a domain is available. Another option is a narrowly scoped
private network solution. Never expose PostgreSQL directly.

The application should use a dedicated PostgreSQL role with only the required
database privileges. Keep OIDC secrets and ingestion tokens in Kubernetes Secrets.
Update GitHub Actions ingestion URL only after the K3s API is reachable and tested.

### 6. Rollback

Keep Neon and its snapshot intact until:
- dashboard reads and writes pass against K3s;
- graph module detail and risk index return correct data;
- a new unified NiFi assessment uploads findings and graph successfully;
- duplicate ingestion and interrupted upload recovery are tested;
- a fresh K3s logical backup has been restored successfully in a test database.

Rollback means restoring the old Render environment configuration and Neon URL.
Do not write to both databases during cutover; that creates divergent state.
