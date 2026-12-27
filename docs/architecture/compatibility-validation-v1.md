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

The worker resolves all associated Maven module POMs for original/candidate dependency-tree snapshots, builds, and tests. Selected paths alone do not establish edit eligibility: the occurrence must also be affected by the selected advisory, and the actual upstream declaration/property owner must be proven. Omitted and advisory-unaffected occurrences expand validation scope, not edit scope. The worker must fail closed when ownership or shared-owner impact cannot be proven; it must not use an unscoped transitive override.

For the NiFi `amqp-client` example, `nifi-code-coverage` remains in validation scope with its omitted 5.35.0 occurrence and conflict reason; `nifi-graph-processors` remains in selected edit scope. The selected and omitted effective versions in each module must be established from their original dependency trees. Only an advisory-affected selected occurrence may drive a change, and only after the actual upstream owner and its complete impact scope are proven.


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


## Advisory-driven remediation and reuse of existing intelligence

**Normative product rule:** compatibility validation is not a general-purpose dependency upgrade operation. EOSA must change a dependency only when the selected package occurrence is affected by an applicable advisory and the proposed version is supported by that advisory's fixed/affected-version evidence. A newer registry version, by itself, is not a remediation reason. A version with no known applicable advisory must not be upgraded merely to reduce a version difference or make the graph uniform. Absence of a known advisory is not proof of security; it means there is no advisory-driven reason to change that version based on the evidence currently available.

### Reuse existing Remediation Intelligence evidence

The six-stage execution model must consume existing assessment and Remediation Intelligence data rather than rebuild parallel inventories or advisory logic:

| Existing source | Evidence already available | Compatibility use |
|---|---|---|
| Selected immutable assessment and canonical inventory | Canonical package identity/PURL, installed version, assessment/source commit | Bind the job to the exact package and source revision |
| Existing advisory/finding evidence | Advisory IDs, affected-version/range or event evidence, package-to-advisory matches and assessment status | Determine whether the installed occurrence is actually affected |
| Remediation Intelligence version analysis | Candidate versions, per-advisory version assessments, fixed-version evidence, registry publication confirmation, release metadata and candidate rationale | Select and explain an advisory-supported candidate; do not independently rediscover candidates |
| Dependency Graph Explorer / canonical module associations | Module selectors, exact occurrence identity, dependency paths, scopes, selected/omitted resolution status and omission reasons | Determine occurrence and module scope; do not reconstruct a second competing graph model |
| Compatibility job context | Pinned source commit, package identity, candidate and captured dependency context | Freeze the evidence used by the worker so later dashboard changes cannot mutate an in-flight job |

The dashboard already presents much of this information. Compatibility job creation should bind references/snapshots of the existing evidence to the job. It should not create a second advisory matcher, candidate ranker, canonical inventory, or dependency-path explorer. The worker may independently verify relevant facts against the pinned source and resolved dependency tree, but should not silently replace the assessment's advisory scope or candidate rationale.

**Current implementation gap:** the compatibility creation request currently accepts candidate_version and captures canonical package/dependency context. The job contract must additionally bind the selected advisory scope and the candidate's per-advisory evidence (or immutable references/digests to those records). Do not infer the advisory scope later from a mutable dashboard view. If the selected candidate cannot be tied to the relevant advisory evidence, fail closed as inconclusive.

### Six-stage advisory-driven execution model

1. **Advisory analysis — reuse.** Read the existing package/advisory matches and version applicability evidence from the selected assessment. Establish which advisory IDs affect the installed package version. Do not run a broad upgrade policy or treat every outdated version as vulnerable.
2. **Occurrence classification — reuse.** Use canonical module associations and Dependency Graph Explorer occurrence evidence. Classify each occurrence by advisory applicability and resolution status (selected, omitted/conflicting, or unknown), preserving exact module, edge, path, scope and omission reason. A package-level advisory match must not automatically make every module occurrence editable.
3. **Ownership resolution — new worker capability.** For affected, selected occurrences only, trace the dependency path to the real Maven declaration/property owner. Inspect the selected module's POM and local parent chain first, then prove upstream ownership from the dependency chain and relevant POM metadata. Establish whether an owner is shared with other paths/modules. Do not invent an owner or use a blind module-level dependencyManagement override as a fallback.
4. **Scoped remediation — gated.** Change only a proven owner when the change is demonstrably safe for all paths it controls. If the owner also controls an omitted or otherwise unaffected occurrence, assess the impact on that occurrence before editing. If a safe scope cannot be proven, make no edit and return inconclusive with owner/path evidence. Never upgrade an unaffected occurrence merely because a shared version is older.
5. **Independent compatibility validation — reuse scope, expand evidence.** Resolve original and candidate dependency trees for all associated modules. Build and test the relevant modules, including omitted/unaffected modules where needed to detect collateral effects. Verify the selected affected occurrence resolves to the advisory-supported candidate, and verify omitted/unaffected occurrences have not been unintentionally changed. A deliberate shared-owner change may affect multiple occurrences only when its impact is explicitly proven and recorded.
6. **Security reassessment — reuse the established pipeline, verify the result.** Generate a fresh SBOM from the candidate source state and reassess it against OSV/advisory data. Confirm the targeted advisory is no longer applicable to the affected occurrence. Record remaining matches, query failures, skipped components and coverage limitations. A zero-match result is not sufficient when query errors or incomplete evidence exist.

### Remediation eligibility gate

All three conditions are required before a POM edit:

- **Advisory eligibility:** the installed version for the occurrence is affected by the selected applicable advisory, based on supported range/event semantics.
- **Resolution eligibility:** the occurrence is selected/effective in the dependency graph. Omitted/conflicting occurrences remain validation evidence, not automatic edit targets.
- **Ownership eligibility:** the actual declaration/property owner is proven and the scope of its effect is understood.

| Advisory-affected | Resolution status | Owner proven | Required behavior |
|---|---|---|---|
| Yes | Selected | Yes | Eligible for a narrowly scoped candidate edit, subject to shared-owner impact analysis |
| Yes | Omitted/conflicting | Any | Do not edit from this occurrence; preserve and validate its resolution |
| No | Selected | Any | Do not edit; no advisory-driven remediation is required |
| Yes | Selected | No | Do not edit; return inconclusive and report the unresolved path/owner |
| No | Omitted/conflicting | Any | Preserve as evidence; no remediation |

Candidate selection must use the advisory's affected/fixed semantics and existing candidate evidence. It must not simply choose the numerically/latest published version. A registry publication check is useful candidate evidence but is not proof that a version fixes the selected advisory.

### Dependency conflict semantics

A dependency graph difference is not, by itself, a dependency conflict. Expected version changes required to remediate a selected advisory are expected candidate effects. Conflict analysis must instead identify unintended mediation changes, incompatible competing constraints, unexpected additions/removals, unresolved dependencies, or collateral changes to omitted/unaffected occurrences. The check must distinguish expected, explained changes from actual conflicts and preserve both graph snapshots as evidence.

For the NiFi com.rabbitmq:amqp-client example, nifi-graph-processors is the selected occurrence and nifi-code-coverage is omitted with a conflict reason. The latter remains in validation scope but is not an edit target. If the installed version in either occurrence is not affected by the advisory being remediated, it must not be upgraded solely because the selected occurrence is being changed. If a proven shared upstream owner would change both paths, EOSA must establish and report that collateral effect before any edit; otherwise it must stop inconclusively.

### Required per-occurrence audit evidence

Record, at minimum: package PURL and installed version; advisory ID and affected/fixed range or event evidence; candidate version and per-advisory candidate assessment; module and exact occurrence/edge identity; selected/omitted status and reason; original resolved version; declaration/property owner and proof; all paths controlled by that owner; POM files changed; candidate resolved version per occurrence; build/test outcome per module; and fresh security reassessment outcome. Keep the assessment evidence immutable and attach the compatibility execution's derived evidence to the durable job.

## Dependency occurrence scope evidence

The API's Graph Explorer occurrence resolver preserves the raw dependency scope for each incoming dependency edge. It resolves scope in this order:

1. Explicit edge.scope from the graph record.
2. Explicit scope metadata in edge attributes (scope, dependency_scope, or maven_scope).
3. The trailing scope in the raw Maven target coordinate (group:artifact:type:version:scope or group:artifact:type:classifier:version:scope).
4. Canonical association scope metadata when graph-edge scope is unavailable.

The resolver returns the raw Maven scope (compile, runtime, test, provided, system, or import); it does not infer scope from the root module, path position, or package name. Missing/unsupported scope remains unknown rather than being guessed. The same rule applies to target occurrences and related-version context-only occurrences. Regression coverage verifies recovery of compile from a coordinate when the edge omits an explicit scope field.

## Advisory-bound remediation eligibility

Before any source edit, the worker now requires advisory evidence bound to the exact canonical package ID and PURL. It evaluates the installed version against every bound OSV affected-version list/range and evaluates the proposed candidate against the same evidence. Remediation proceeds only when every bound advisory confirms the installed version is affected and the candidate is outside the affected range. Missing, malformed, ambiguous, or non-comparable evidence is inconclusive and produces no edit. A confirmed not-affected result is not eligible for remediation.

Maven ownership is a separate gate. A direct or inherited declaration/property must be resolved from the selected module's local parent chain. A transitive package with no proven declaration/property owner is rejected; EOSA no longer injects a module-level dependencyManagement override merely because a graph path contains the package. This deliberately favours an inconclusive result over an unproven edit. Shared-property impact still requires explicit collateral-consumer analysis before broadening an edit.


## Ordered execution and terminal evidence lifecycle

The GitHub Actions workflow orchestrates preparation, one isolated worker execution, terminal-result submission, evidence publication, and final decision enforcement. Gate decisions are made only inside the worker in strict order: advisory eligibility; dependency ownership and collateral-consumer preflight; candidate edit and graph integrity; build and tests; fresh SBOM and security reassessment. The workflow does not create synthetic post-hoc gate steps that merely reread result JSON. Its summary reports the worker's actual per-gate states.

The worker shares a mutable execution state with its terminal-result handler. If a later gate stops execution, completed checks and evidence remain intact; only checks not reached are marked `not_run`. Maven edits are preflighted across every selected owner and collateral consumer before the first POM is changed, preventing partial source edits when a later owner cannot be resolved. For transitive packages without a proven editable owner, the worker reports the graph dependency paths as diagnostic evidence but remains inconclusive; a dependency path alone is not an edit instruction.
