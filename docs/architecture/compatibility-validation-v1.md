# Compatibility validation contract (v1)

## Trust boundary

EOSA's API never executes application build scripts. Customer-controlled workers perform dependency resolution, builds and tests in a disposable workspace. Workers must use least-privilege credentials, resource limits, restricted network access, and no production secrets.

## Lifecycle

1. An authenticated reviewer creates a job for an assessment package and candidate version.
2. EOSA binds the job to the assessment's immutable source commit.
3. A customer-controlled worker checks out that exact commit, applies the candidate in a disposable worktree, and runs ecosystem-specific checks.
4. The worker submits structured check evidence to the authenticated result endpoint.
5. EOSA validates the evidence contract and computes a conservative aggregate. It never auto-approves or sets a recommended version.

## Compatibility validation architecture

The diagram shows the control plane, dispatcher, per-request Kubernetes Job, isolated worker, external dependency/advisory sources, and evidence return path. The namespaces shown are the current k3s deployment namespaces.

```mermaid
flowchart TB
  Reviewer["Reviewer — EOSA UI"]
  subgraph Cluster["Self-hosted k3s cluster"]
    subgraph ApiNs["Namespace: eosa-api"]
      API["EOSA API — FastAPI"]
      DB[("EOSA Database — PostgreSQL")]
      API <--> DB
    end
    subgraph WorkerNs["Namespace: eosa-workers"]
      Dispatcher["Worker Dispatcher"]
      Job["Kubernetes Job — one per request"]
      Pod["Ephemeral Validation Worker Pod"]
      Dispatcher -->|"Create Job"| Job --> Pod
    end
    API -->|"Queued validation job"| Dispatcher
    Pod -->|"Checks, evidence, logs"| API
  end
  subgraph External["Restricted outbound dependencies"]
    GitHub["GitHub — pinned source commit"]
    Maven["Maven Central"]
    Npm["npm Registry"]
    OSV["OSV — vulnerability data"]
  end
  Reviewer -->|"Start validation"| API
  API -->|"Job state / result"| Reviewer
  Pod -->|"Checkout exact commit"| GitHub
  Pod -->|"Resolve dependencies"| Maven
  Pod -->|"Resolve dependencies"| Npm
  Pod -->|"Fresh SBOM PURLs"| OSV
```

## Validation sequence

```mermaid
sequenceDiagram
  actor Reviewer
  participant UI as EOSA UI
  participant API as EOSA API
  participant DB as EOSA Database
  participant D as Worker Dispatcher
  participant K as Kubernetes Job
  participant W as Disposable Worker

  Reviewer->>UI: Select package and candidate version
  UI->>API: Create validation request
  API->>DB: Persist queued job, package, candidate and source commit
  D->>API: Claim queued job
  D->>K: Create isolated Kubernetes Job
  K->>W: Start disposable worker
  W->>W: Checkout pinned commit
  W->>W: Resolve ownership and apply candidate
  W->>W: Resolve dependencies, build and run tests
  W->>W: Generate fresh CycloneDX SBOM
  W->>W: Reassess SBOM packages against OSV
  W->>API: Submit check evidence, metadata and logs
  API->>DB: Persist evidence and aggregate result
  UI->>API: Poll job status and result
  API-->>UI: Compatibility decision with evidence
  UI-->>Reviewer: Display result and per-check status
```

## Evidence flow and decision boundary

```mermaid
flowchart LR
  Inputs["Pinned source + candidate + module scope"]
  Resolve["Dependency ownership and resolution"]
  Conflict["Dependency conflict analysis"]
  Build["Build"]
  Tests["Unit / integration tests"]
  SBOM["Fresh CycloneDX SBOM"]
  OSV["OSV reassessment"]
  Evidence["Structured evidence + execution logs"]
  Evaluate["Conservative evidence evaluator"]
  Decision{"All required checks complete?"}
  Passed["Passed — eligible for human review"]
  Failed["Failed — required check failed"]
  Inconclusive["Inconclusive — missing or unresolved evidence"]

  Inputs --> Resolve --> Conflict --> Build --> Tests --> SBOM --> OSV --> Evidence --> Evaluate --> Decision
  Decision -->|"Yes, all passed"| Passed
  Decision -->|"Any required check failed"| Failed
  Decision -->|"Missing, not_run or inconclusive"| Inconclusive
```

## API

- `POST /api/assessments/{assessment_id}/packages/{package_id}/compatibility`
  - Body: `{"candidate_version":"x.y.z"}`
  - Returns a durable job ID, source commit and `queued` status.
- `GET /api/compatibility/jobs/{job_id}`
  - Returns job state and recorded result.
- `POST /api/compatibility/jobs/{job_id}/results`
  - Body contains the exact candidate version, source commit and a `checks` object.

## Required checks

- `dependency_resolution`
- `dependency_conflicts`
- `build`
- `unit_tests`
- `security_reassessment`

Optional checks are `integration_tests` and `api_compatibility`. A missing required check yields `inconclusive`; a failed required check yields `failed`. Missing optional evidence yields `passed_with_warnings`. Only `passed` is eligible for a later recommendation decision. Even then, recommendation remains null pending human approval.

Each check has `status` (`passed`, `failed`, `not_run`, `not_configured`, or `inconclusive`), optional `summary`, and an `evidence` array of artifact references.

## Current implementation boundary

The k3s worker increment adds a dispatcher Deployment, one disposable Kubernetes Job per request, job-scoped worker authentication, Maven/npm candidate update and build/test execution, fresh Syft CycloneDX generation, batched OSV reassessment, evidence metadata submission, dashboard polling and job history. The worker is deliberately conservative: missing tests, dependency mediation, OSV query errors, unsupported workspaces, or incomplete evidence keep the result inconclusive or failed. Full SBOM file retention, private repository credentials, npm workspace-specific targeting, Maven transitive-only targeting, stale-lease recovery after abrupt node loss, and FQDN-based egress policy remain follow-up work. See [k3s compatibility workers](k3s-compatibility-workers.md) for deployment and security configuration.

## Multi-module dependency ownership requirement

A candidate must be evaluated against every canonical application-module association for the package. Resolve each module's dependency path and owning declaration independently, determine whether one proven upstream declaration controls multiple paths or separate changes are needed, and validate every affected module. Preserve selected and omitted/conflicting graph occurrences as evidence. If ownership cannot be established safely, stop with an inconclusive result rather than applying an unscoped transitive override.



## Canonical dependency occurrence handling

Compatibility job creation reconstructs dependency paths from each canonical inventory module association and its exact normalized-graph edge occurrence (module selector plus occurrence index). The API stores two distinct collections:

- `selected_paths`: effective dependency paths. These alone are eligible to drive Maven declaration edits.
- `associated_occurrences`: every matched canonical occurrence, including omitted/conflicting edges, with its module, edge identity, resolution status, omission reason, and ordered node path.

Path reconstruction walks selected edges from the module roots to the associated edge's source node, then appends that exact associated edge. This preserves an omitted edge as evidence without treating it as an effective dependency. Multiple simple routes are retained up to the configured per-occurrence and total bounds. The context records completeness and truncation metadata; the worker refuses Maven remediation when enumeration is incomplete.

The worker resolves all associated Maven module POMs for original/candidate dependency-tree snapshots, builds, and tests. It edits only modules represented by selected paths. An omitted occurrence therefore expands validation scope, not edit scope. Maven mediation in that module is checked through its actual resolved dependency tree. The worker continues to fail closed when no editable declaration/property owner can be proven.

For the NiFi `amqp-client` example, `nifi-code-coverage` remains in validation scope with its omitted 5.35.0 occurrence and conflict reason; `nifi-graph-processors` remains in selected edit scope. The selected effective version in the first module must be established from its dependency tree before deciding which upstream declaration can safely change.


## Current orchestration (PR #184, 2026-12-26)

The lifecycle above describes the compatibility evidence contract and worker behavior. Its earlier K3s dispatcher execution sequence is superseded for the current deployment by central GitHub Actions:

- API creates and persists the job, then dispatches `.github/workflows/compatibility-validation.yml` using a GitHub App installation token.
- Workflow dispatch accepts only an opaque `job_id`; it fetches the immutable job context through the API workflow-start callback.
- Workflow-start/failure callbacks use the configured shared callback bearer. Workflow-start returns a short-lived job-scoped token for the worker's result submission.
- A GitHub-hosted `ubuntu-latest` runner builds `dashboard/worker.Dockerfile` and runs the worker container with resource limits. The API does not execute application build scripts.
- The worker submits structured results using the job-scoped token; the API validates and aggregates evidence as defined above.
- The old K3s dispatcher is scaled to zero in the current deployment and retained only for rollback. See [Kubernetes compatibility workers](k3s-compatibility-workers.md) for the legacy deployment record and migration status.

**Acceptance status:** PR #184 CI and image publication passed, and the API rollout/health check succeeded. A controlled end-to-end job (dispatch → workflow start → worker → result submission → dashboard evidence) has not yet been confirmed. Do not claim the migration is end-to-end validated until that test passes.

**Security limitations:** callback authentication currently uses a shared bearer secret rather than GitHub OIDC token verification; private source checkout is not implemented; workflow reruns for an already-bound job are not yet supported cleanly.
