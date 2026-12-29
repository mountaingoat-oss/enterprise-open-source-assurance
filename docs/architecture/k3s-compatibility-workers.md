# Kubernetes compatibility workers

## Architecture

EOSA keeps build execution outside the API process. A single dispatcher Deployment polls the authenticated internal claim endpoint and creates one disposable Kubernetes Job per compatibility request in the `eosa-workers` namespace. Each Job checks out the assessment's immutable GitHub commit, updates the selected Maven/npm dependency, runs dependency resolution/build/tests, generates a fresh CycloneDX SBOM with Syft, queries OSV for versioned PURLs, submits structured evidence using a job-scoped token, and exits. Kubernetes TTL cleanup removes completed Jobs and Pods.

## Deployment topology

```mermaid
flowchart TB
  subgraph K3s["Customer-managed k3s cluster"]
    subgraph Api["Namespace: eosa-api"]
      API["EOSA API Deployment"]
      DB[("EOSA Database")]
      API <--> DB
    end
    subgraph Workers["Namespace: eosa-workers"]
      D["Dispatcher Deployment"]
      J["Kubernetes Job"]
      P["Disposable Worker Pod"]
      D -->|"Create / observe / clean up"| J --> P
    end
    API -->|"Authenticated claim endpoint"| D
    P -->|"Job-scoped token: result submission"| API
  end
  subgraph Egress["Outbound dependencies — restricted"]
    GH["GitHub source repository"]
    MC["Maven Central"]
    NR["npm Registry"]
    OSV["OSV API"]
  end
  P --> GH
  P --> MC
  P --> NR
  P --> OSV
```

## Worker execution sequence

```mermaid
sequenceDiagram
  participant API as EOSA API
  participant D as Dispatcher
  participant K as Kubernetes
  participant P as Worker Pod
  participant E as External Sources

  API->>D: Expose queued job through claim endpoint
  D->>API: Claim job with dispatcher credential
  D->>K: Create Job with job-scoped token
  K->>P: Schedule disposable Pod
  P->>E: Checkout pinned source and resolve dependencies
  P->>P: Apply candidate and run build/tests
  P->>P: Generate CycloneDX SBOM
  P->>E: Query OSV for candidate inventory
  P->>API: Submit structured checks and evidence
  P->>K: Exit
  K->>K: TTL cleanup of completed Job/Pod
```

## Prerequisites

- k3s with a CNI that enforces Kubernetes NetworkPolicy.
- The EOSA API Service is named `eosa-api` in namespace `eosa-api`, listening on port 8000. Adjust `deploy/compatibility-workers.yaml` if your Service differs.
- The assessment's normalized dependency graph retains `source_repository` as `owner/repository` or a GitHub HTTPS URL.
- The source repository must be public and explicitly allowlisted. This first worker image does not support private Git credentials.
- A dedicated high-entropy dispatcher token shared between the API and dispatcher.

## Configure API

Create a Secret in the API namespace and add these environment variables to the API Deployment:

```bash
TOKEN="$(openssl rand -hex 32)"
sudo kubectl -n eosa-api create secret generic eosa-worker-api \
  --from-literal=dispatcher-token="$TOKEN" \
  --from-literal=allowed-source-repositories="mountaingoat-oss/nifi" \
  --dry-run=client -o yaml | sudo kubectl apply -f -
```

Add to the API container:

- `EOSA_WORKER_DISPATCHER_TOKEN` from Secret key `dispatcher-token`.
- `EOSA_ALLOWED_SOURCE_REPOSITORIES` from Secret key `allowed-source-repositories`.

Apply the API environment patch and restart the API so the internal worker routes receive the secret-backed configuration:

```bash
sudo kubectl patch deployment eosa-api -n eosa-api --type=strategic \
  --patch-file deploy/eosa-api-worker-env.patch.yaml
sudo kubectl -n eosa-api rollout status deployment/eosa-api --timeout=180s
```

Create the worker namespace before creating its Secret:

```bash
sudo kubectl create namespace eosa-workers --dry-run=client -o yaml | sudo kubectl apply -f -
```

The dispatcher Secret in `eosa-workers` must contain the same token and allowlist:

```bash
sudo kubectl -n eosa-workers create secret generic eosa-worker-config \
  --from-literal=dispatcher-token="$TOKEN" \
  --from-literal=allowed-source-repositories="mountaingoat-oss/nifi" \
  --dry-run=client -o yaml | sudo kubectl apply -f -
```

Keep the token in a password manager/secret manager; do not commit it to Git or shell history. Use a secure secret-generation/deployment process in production.

## Build and deploy

The worker image is published by `.github/workflows/publish-eosa-worker.yml` as `worker-latest` and `worker-<commit-sha>`.

After the worker image is published and the API has the required environment variables:

```bash
sudo kubectl apply -f deploy/compatibility-workers.yaml
sudo kubectl -n eosa-workers rollout status deployment/eosa-worker-dispatcher --timeout=180s
sudo kubectl -n eosa-workers get pods
```

## Security controls

- Dispatcher has namespaced RBAC limited to Job create/get/list/delete.
- Worker Pods have no Kubernetes service-account token, run non-root, drop Linux capabilities, disable privilege escalation, and have CPU/memory/deadline limits.
- Workers receive a short-lived per-job bearer token; only its SHA-256 hash is stored in the job result document.
- Worker egress is limited to the EOSA API, cluster DNS and public HTTP(S). The NetworkPolicy must be enforced by the installed CNI.
- Source repositories are allowlisted. No GitHub write token, application secret, or production credential is passed to the worker.
- Jobs are never auto-merged and the evaluator never sets a recommended version.

## Current implementation limits

- Public GitHub source repositories only; private source checkout needs a separate short-lived read-only credential design.
- Maven updates currently use the Maven Versions plugin against declared dependencies. A transitive-only dependency or multi-module edge case may fail closed rather than being force-pinned.
- npm updates currently operate on the root package manifest/lockfile; workspace-specific targeting is not yet implemented.
- The first OSV reassessment checks versioned PURLs from the fresh Syft SBOM. A match anywhere in the candidate inventory fails the required security check, which is deliberately conservative.
- SBOM evidence is represented in the job record by its SHA-256, component count and format; the full SBOM file itself is not yet retained in an external artifact store. The OSV match summary and command output summaries are retained.
- NetworkPolicy egress allows public TCP 80/443, not an FQDN allowlist. For stronger isolation, deploy an egress proxy with domain allowlisting and dedicated worker nodes.
- The initial dispatcher has no lease expiry/requeue controller for nodes lost mid-job. An interrupted running job requires operator review before retry.


## Migration status — 2026-12-26 (PR #184)

<blockquote>
**Legacy / rollback-only:** This document describes the former K3s dispatcher execution model. It is not the active compatibility execution path in the current deployment.
</blockquote>

PR #184 moved compatibility orchestration to `.github/workflows/compatibility-validation.yml`. The API dispatches the workflow through a GitHub App installation token; the GitHub-hosted runner builds and runs the existing worker container; callbacks obtain persisted job context and a job-scoped result token from the API. See [Compatibility validation contract](compatibility-validation-v1.md) and [Consolidated EOSA system architecture](eosa-architecture.md).

On 2026-12-26, the live `eosa-worker-dispatcher` Deployment in namespace `eosa-workers` was scaled to zero after it continued polling the legacy `/api/internal/compatibility/claim` endpoint and receiving 401 responses. Verification showed Deployment `0/0` and no Pods in the namespace. The manifest and documentation are retained for rollback/reference; do not apply `deploy/compatibility-workers.yaml` as part of normal deployment.

The worker image/Dockerfile and worker implementation remain in use by the GitHub Actions workflow. This migration changes orchestration/placement, not the compatibility evidence contract.

### Current migration gaps

- End-to-end GitHub Actions compatibility validation has not yet been demonstrated.
- Shared callback bearer authentication should be replaced or supplemented with GitHub OIDC token verification.
- Private source repository checkout is not supported.
- Workflow reruns for a job already bound to a run/attempt need explicit handling.
- Retire/remove legacy K3s dispatcher resources only after end-to-end acceptance and rollback review.


## Superseded execution model — current status 2026-12-29

<blockquote>
**Historical / rollback-only. Do not use for normal compatibility execution.**
</blockquote>

This page documents the former K3s dispatcher/Job architecture. PR #184 moved active orchestration to central GitHub Actions. The API dispatches a workflow through a GitHub App; a GitHub-hosted runner builds `dashboard/worker.Dockerfile` and executes the worker container. The live `eosa-worker-dispatcher` Deployment in namespace `eosa-workers` is intentionally scaled to zero. Do not apply the legacy dispatcher manifest or scale it up for routine validation. The worker implementation and Dockerfile remain active through the GitHub Actions workflow.

See [`compatibility-validation-v1.md`](compatibility-validation-v1.md), [`eosa-architecture.md`](eosa-architecture.md), and decision D-033 for the current contract.
