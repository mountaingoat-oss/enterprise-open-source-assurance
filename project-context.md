# EOSA Project Context

This file records durable architecture decisions, implementation constraints, and important workflow outcomes. Update it when a major decision is made or a material behavior changes. Keep entries evidence-based and distinguish implemented behavior from pending requirements.

## Decision log

### 2026-12-24 — Architecture documentation and diagram maintenance standard

**Decision**

Architecture documentation is maintained as version-controlled source alongside implementation. The architecture index is `docs/architecture/README.md`; the system and technology overview is `docs/architecture/system-overview.md`.

**Diagram conventions**

- Embed Mermaid diagrams directly in the Markdown document that explains the architecture. GitHub renders these diagrams in the document view and keeps their source reviewable in pull requests.
- Store presentation-quality SVG assets under `docs/architecture/images/` and embed them using relative paths when precise visual composition is required.
- Keep diagram source version-controlled and update it in the same pull request as the behavior or architecture change it represents.
- Explicitly label trust boundaries, namespaces, external dependencies, asynchronous transitions, and evidence flows.
- Mark planned behavior separately from implemented behavior. A diagram is not evidence that a component is deployed.
- Update the relevant architecture document and this project context when a material decision or behavior changes.

**Initial documentation implementation**

- Added an architecture documentation index and change checklist.
- Added system context, technology responsibility, k3s topology, and evidence lifecycle diagrams.
- Added compatibility-validation architecture, sequence, and decision-flow diagrams.
- Added k3s worker topology and execution sequence diagrams.

**Ongoing requirement**

Every material architecture, data-model, workflow, security-boundary, or deployment change must update the relevant diagram/document and this decision log in the same change set.

### 2026-12-24 — Maven compatibility validation must respect all canonical module associations

**Context**

The canonical inventory identifies two application-module associations for `com.rabbitmq:amqp-client`:

1. `nifi-code-coverage`
2. `nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors`

The stored dependency-graph evidence records two different paths:

- `nifi-code-coverage`: `metrics-graphite → amqp-client`. This occurrence was omitted from the selected graph because of a conflict with version `5.38.0`.
- `nifi-graph-processors`: `nifi-graph-test-clients → janusgraph-core → metrics-graphite → amqp-client`. This occurrence was selected.

**Decision / requirement**

Compatibility validation for a package candidate must operate over every canonical application-module association for that package, not only the currently selected module/path.

For each module association, the worker must:

1. Retrieve the association by canonical package identity.
2. Resolve and retain that module's dependency path.
3. Identify the owning dependency declaration/property for the path.
4. Determine whether the owner is local, inherited, or otherwise not safely editable.
5. Determine whether a shared upstream declaration controls multiple paths or separate changes are required.
6. Build and test every affected module against the candidate dependency graph.
7. Preserve both original and candidate graph evidence, including omitted/conflicting occurrences and their reasons.

An omitted or conflicting occurrence remains relevant evidence and must not be silently discarded from remediation scope.

### 2026-12-24 — Maven empty relativePath handling (PR #167)

**Implemented**

PR [#167](https://github.com/mountaingoat-oss/enterprise-open-source-assurance/pull/167) was merged. When a selected Maven module declares an empty `<relativePath/>`, the worker retains that module's own `pom.xml` as the local parent chain and stops filesystem parent traversal. This follows Maven semantics: an empty relativePath disables local parent lookup.

- Direct declarations and version properties owned by the selected module remain eligible for safe updates.
- If the declaration/property is supplied only by an external parent, the local chain has no editable owner and resolution fails closed.
- The implementation must not fabricate, fetch, or modify an external parent POM.

**Regression coverage added**

- The selected module POM remains in the chain and its own property can be resolved.
- A property supplied only by the external parent is not assigned an invented local owner.

**Current observed validation outcome**

The attached compatibility validation for candidate `5.39.0` is **inconclusive**. Its dependency-resolution stage reports:

> No Maven declaration for com.rabbitmq:amqp-client exists in selected module/parent chain nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors; refusing an unscoped override: transitive dependency ownership requires an upstream dependency change.

Conflict analysis, build, unit tests, fresh security reassessment, and integration tests did not run because resolution stopped first. API compatibility has no result.

**Interpretation / next implementation requirement**

PR #167 addresses how the selected module's local Maven parent chain is represented. It does not establish ownership of a transitive dependency that is absent from that local chain, nor does it implement multi-module candidate evaluation.

The next compatibility-validation change must resolve dependency ownership across both canonical module associations and their complete dependency paths. It must identify the actual editable upstream declaration for each path, safely apply a shared change only when evidence proves one owner controls both paths, otherwise model separate changes, and then validate all affected modules. If ownership cannot be proven from available source evidence, remain inconclusive and report the exact unresolved owner/path rather than applying an unscoped override.

## Working principles

- Canonical inventory is the source of application-module association scope.
- Preserve graph provenance, module associations, dependency paths, and omission/conflict reasons.
- Never invent an editable Maven owner or perform an unscoped transitive version override.
- Compatibility is established only after dependency resolution, conflict analysis, builds, tests, and required reassessments complete for every affected module.
- Keep original and candidate dependency graphs as separate evidence artifacts.


## 2026-12-24 — Consolidated architecture baseline

The repository architecture review is consolidated in [docs/architecture/eosa-architecture.md](docs/architecture/eosa-architecture.md), with the decision register in [docs/architecture/decisions.md](docs/architecture/decisions.md) and navigation in [docs/architecture/README.md](docs/architecture/README.md).

The current system model includes the pinned-source GitHub Actions assessment pipeline; Syft SBOM; Maven and npm dependency graph collection; whole-repository ecosystem discovery; canonical inventory; direct OSV query/version assessment; module impact; authenticated chunked API ingestion; PostgreSQL dashboard/read models; persistent finding disposition/remediation; and the K3s dispatcher/disposable compatibility worker architecture.

Important current-state distinctions:
- Maven and npm graph collection are integrated; Python, Go, Rust, Yarn and pnpm are discovery-only pending collectors.
- Maven impact analysis is implemented; equivalent npm impact/compatibility analysis remains incomplete.
- Canonical inventory is authoritative for Stage 3, with exactly one OSV query outcome per canonical package.
- A package may have multiple application-module associations. Compatibility scope must include every association, including omitted/conflicting graph occurrences.
- Candidate version discovery is separate from compatibility validation; required checks must complete and human approval remains mandatory.
- PR #167 correctly handles an empty Maven relativePath by retaining the selected module's own POM and stopping local parent traversal. It does not resolve the transitive amqp-client declaration owner across both nifi-code-coverage and nifi-graph-processors. This remains an explicit follow-up: determine the real owner(s), validate all affected modules, and fail closed if ownership is ambiguous.
- The dashboard inventory read model is derived from immutable assessment documents and requires a controlled, separate backfill/reconciliation process.
- API and worker are separate runtime images; the API does not execute builds. Worker jobs are disposable, allowlisted, and currently public-repository-only.

For future changes, update the consolidated architecture and decision register in the same PR as any material architecture change. Distinguish implemented behavior, partial implementation, and future direction.


### 2026-12-24 — Preserve all canonical Maven dependency occurrences in compatibility jobs

**Implemented on branch `fix/maven-all-module-occurrences`; pending CI and review.**

- Added `scripts/remediation/dependency_paths.py` to match canonical module associations to exact normalized-graph edge occurrences and reconstruct bounded simple paths from module roots.
- Compatibility job context now separates `selected_paths` (edit-eligible effective paths) from `associated_occurrences` (all selected and omitted/conflicting occurrences).
- Each occurrence retains module selector/path, occurrence index, dependency-path reference, edge ID, resolution status, omission reason, and ordered node evidence.
- Path enumeration includes explicit completeness, truncation, missing-occurrence counts, and configured limits. Maven worker execution fails closed when evidence is incomplete.
- Worker resolves every associated Maven module for original/candidate dependency-tree snapshots, builds, and tests. Only modules with selected paths are passed to Maven declaration editing.
- Added regression coverage for selected plus omitted module occurrences, missing edge evidence, all-associated-module validation scope, and incomplete enumeration rejection.

**Known boundary:** this change preserves occurrence evidence and validates all associated modules. It does not yet discover an upstream transitive Maven declaration owner when no editable declaration/property exists in the selected module's local parent chain. In that case the existing fail-closed behavior remains intentional. CI and runtime validation are pending.


## 2026-12-26 — Compatibility execution moved from K3s dispatcher to central GitHub Actions

**Implemented in PR #184**

- PR [#184](https://github.com/mountaingoat-oss/enterprise-open-source-assurance/pull/184), merge commit `dc1eca106298ac426ad98783351d8b0f46e5186e`, moves compatibility validation orchestration to a central GitHub Actions workflow: `.github/workflows/compatibility-validation.yml`.
- The API remains the durable job-control plane: it creates and persists the queued job, dispatches the workflow through a GitHub App, issues a job-scoped worker token at workflow start, validates submitted evidence, and aggregates the result.
- GitHub Actions accepts only an opaque `job_id` as workflow_dispatch input. The workflow obtains captured job context from the API; it does not accept source repository, candidate version, or other mutable job context from the dispatch caller.
- The workflow runs on GitHub-hosted `ubuntu-latest`, builds the existing `dashboard/worker.Dockerfile` image, executes the compatibility worker in a resource-limited container, and submits evidence to the API. Application build scripts remain outside the API process.
- GitHub App authentication uses RS256 JWT to obtain an installation token with Actions write permission. The workflow callback uses `EOSA_WORKER_DISPATCHER_TOKEN` / `EOSA_WORKFLOW_CALLBACK_TOKEN`; job results use a separate job-scoped token whose hash is persisted.
- Required GitHub repository configuration: variable `EOSA_API_URL`; secrets `EOSA_WORKFLOW_CALLBACK_TOKEN` and `EOSA_ALLOWED_SOURCE_REPOSITORIES`. API deployment also requires the GitHub App ID, installation ID, private key, target repository, workflow name, and ref as environment configuration.
- PR #184 CI and both image-publish workflows passed on the merge commit: Assurance Framework CI run 51964674637; Compatibility Worker CI run 51964674618; API image run 51964674629; worker image run 51964674708.

**Runtime deployment observed on 2026-12-26**

- API Deployment `eosa-api` in namespace `eosa-api` was updated to image `ghcr.io/mountaingoat-oss/enterprise-open-source-assurance:dc1eca106298ac426ad98783351d8b0f46e5186e`; rollout completed and the replacement pod reached `1/1 Running`. API startup and `GET /api/health` returned 200.
- Kubernetes Secret `eosa-github-app` exists in namespace `eosa-api` with keys `app-id`, `installation-id`, and `private-key`. Do not record secret values in repository documentation.
- Public API hostname `https://eosa-api.mountaingoat.in` resolves to the EC2 host and is fronted by host Nginx with a Let's Encrypt certificate valid 2026-12-26 through 2027-03-26. Nginx proxies to the API ClusterIP. The API Service remains internal ClusterIP; Nginx is the public TLS entry point.
- The old `eosa-worker-dispatcher` Deployment in namespace `eosa-workers` was deliberately scaled to zero after confirming it was still polling the legacy `/api/internal/compatibility/claim` endpoint and receiving 401 responses. Observed state: Deployment `0/0`; no Pods in `eosa-workers`. The Deployment definition is retained for rollback; it is not the active compatibility execution path.
- API logs captured before/around scale-down include requests from old pod IP `10.42.0.168`. Those are historical log entries; their presence in a later `--since` window does not prove the pod is still running. A fresh post-scale-down observation is still required to confirm no new claim calls.

**Not yet proven / remaining validation**

- No end-to-end compatibility job has yet been confirmed through GitHub Actions dispatch, worker execution, result submission, and dashboard evidence display. A successful image publish and API health check are not an end-to-end test.
- Confirm GitHub App JWT/installation authentication and workflow dispatch with a controlled compatibility job; inspect the resulting workflow run, API job state, persisted checks, and UI evidence.
- Workflow reruns are not fully supported for an already-started job; callback logic binds the job to a workflow run/attempt.
- The callback currently uses a shared bearer secret rather than validating GitHub OIDC identity. Harden this trust boundary before treating the service as production-ready.
- Worker source checkout remains public-repository-only and allowlisted. Private repository credentials are not implemented.
- Review public API exposure, including `/docs`, `/openapi.json`, internal route protections, Nginx access controls, and external scan traffic. A logged `GET /.env` returning 404 is consistent with opportunistic internet probing and is not by itself evidence of compromise.

**Operational rule**

Do not scale the legacy K3s dispatcher back up for normal operation. Restore it only as an intentional rollback. Do not describe GitHub Actions compatibility execution as end-to-end validated until a real controlled job completes and its evidence is visible in EOSA.


## 2026-12-27 — Advisory-scoped remediation and reuse of Remediation Intelligence evidence

**Decision**

EOSA is an advisory-driven remediation platform, not a general dependency-upgrade bot. A dependency occurrence is eligible for an edit only when it is affected by the selected applicable advisory, is selected/effective in the dependency graph, and has a proven Maven declaration/property owner whose full impact scope is understood. Newer registry versions or dependency graph differences alone do not justify upgrades.

**Reuse existing platform evidence**

The Remediation Intelligence page and underlying assessment already provide the core inputs for the six-stage model:

- Assessment identity, pinned source commit, canonical package/PURL and installed version.
- Package/advisory matches and version applicability/affected-range evidence.
- Candidate versions, per-advisory candidate assessments, fixed-version evidence, registry publication confirmation and rationale.
- Dependency Graph Explorer module associations, exact occurrence/path evidence, scopes, selected/omitted status and omission reasons.
- Existing compatibility job context and evidence history.

Do not create a second advisory matcher, candidate ranker, canonical inventory, or dependency-path explorer. Compatibility job creation must bind the selected advisory IDs and per-advisory candidate evidence (or immutable references/digests) into its durable job record. Current job creation captures candidate version and canonical dependency context but does not yet bind the advisory scope/evidence; this is an implementation gap.

**Six-stage execution model**

1. Reuse assessment advisory evidence to identify which installed versions are affected by the selected advisory. Do not upgrade versions merely because a newer release exists.
2. Reuse canonical module associations and Dependency Graph Explorer occurrence evidence to classify each occurrence as advisory-affected/unaffected and selected/omitted/unknown.
3. For affected selected occurrences only, resolve the actual Maven declaration/property owner, including upstream transitive owners and shared ownership across paths.
4. Edit only a proven owner when the impact on all controlled paths is understood. If ownership or safe scope is ambiguous, do not edit; return inconclusive. Never use a blind module-level override.
5. Validate original/candidate dependency trees and build/test all associated modules as needed to detect collateral effects. Confirm affected selected occurrences resolve to the advisory-supported candidate and omitted/unaffected occurrences are not unintentionally changed.
6. Generate a fresh SBOM and reassess against OSV/advisory evidence. Preserve query failures, skipped components and coverage gaps; do not call incomplete reassessment clean.

**Occurrence eligibility matrix**

| Advisory affected? | Resolution | Owner proven? | Action |
|---|---|---|---|
| Yes | Selected | Yes | Eligible for scoped edit, subject to shared-owner analysis |
| Yes | Omitted/conflicting | Any | No edit from this occurrence; retain as evidence |
| No | Selected | Any | No advisory-driven edit |
| Yes | Selected | No | Fail closed as inconclusive |
| No | Omitted/conflicting | Any | Preserve evidence; no edit |

**Conflict semantics**

Expected advisory-driven version changes are not conflicts merely because the dependency graph differs. Conflict analysis must identify unintended mediation, incompatible constraints, unresolved dependencies, unexpected additions/removals and collateral changes to omitted/unaffected occurrences.

**NiFi reference case**

For com.rabbitmq:amqp-client, nifi-graph-processors is the selected occurrence and nifi-code-coverage is omitted/conflicting. The selected occurrence is the initial edit candidate only if the installed version is affected by the selected advisory. The omitted module remains in validation scope. If a shared upstream owner changes both paths, EOSA must prove and record the impact on both; otherwise it must not edit.

Normative details: [Compatibility validation contract](docs/architecture/compatibility-validation-v1.md), [Architecture decision register D-025](docs/architecture/decisions.md).

## 2026-12-27 — Scope evidence and canonical/graph separation

**Implemented in PR #200**

- Dependency occurrence scope is extracted from explicit graph edge scope, edge attributes, or the trailing scope in the raw Maven target coordinate. Canonical association scope is a fallback only.
- Raw Maven scopes such as compile and test are retained. Missing scope is not inferred.
- The same scope extraction applies to target occurrences and related-version context-only occurrences.
- Regression coverage verifies that a selected occurrence still reports compile when the edge's explicit scope field is absent but its target coordinate carries the Maven scope.

**Evidence-model clarification (PRs #197–#199)**

Canonical inventory determines which package versions exist and where they are associated. The dependency graph enriches those canonical associations with exact paths, occurrence indices, dependency scope, and selected/omitted resolution status. Related package versions are retained as context-only evidence and never become remediation targets. The amqp-client reference validation now shows the omitted 5.35.0 path and selected 5.38.0 competing path in nifi-code-coverage, plus the selected 5.35.0 occurrence in nifi-graph-processors.

This confirms the dependency-context presentation for the reference case. It does not establish advisory applicability, declaration ownership, safe edit scope, or compatibility; those remain separate gates.


## 2026-12-28 — Maven Gate 2/3 correctness, selected-module reactor validation, and evidence UI

The following changes are merged to `main` through PRs #223–#229.

### Gate 2 ownership evidence — PR #223

For transitive Maven dependencies, evidence now distinguishes the upstream artifact POM/BOM/property that supplied the version from the selected consumer POM where a scoped `dependencyManagement` override may be applied. The consumer override must not be described as an edit to the upstream owner. Non-controlling collateral declarations remain visible; unresolved selected-owner properties remain fail-closed.

### Maven reactor parser and baseline — PRs #224–#226

- Maven dependency-plugin execution markers are parsed from the reactor output, retaining the selected project's own dependency tree.
- Complete output from the targeted reactor dependency-tree command is retained for parsing; persisted diagnostics remain bounded.
- The worker captures a fresh pre-edit effective Maven tree for the selected application module using the pinned Dependency Plugin from the repository root with `-pl <module> -am`.
- The post-edit candidate tree is generated with the same command/parser/normalization, making the before/after comparison apples-to-apples.
- The pre-edit Maven-resolved package version must match the installed version from the immutable selected occurrence evidence. A mismatch is fail-closed/inconclusive.
- The candidate tree must resolve exactly to the requested candidate and contain no unrelated effective graph changes.

For Gate 3, `expected_installed` is derived from selected occurrence evidence for that module; `expected_candidate` is the candidate requested by the job. They are expectations, not actual resolution results. The actual values are separately recorded as `pre_edit_maven_resolved_versions` and `candidate_resolved_versions`. The first must equal the installed expectation and the second must equal the candidate expectation. These values are module/occurrence-scoped, not package-wide across all module associations.

### Selected-module reactor builds/tests and OSV reassessment — PR #228

Maven build/test commands now use the repository root POM and `-pl <selected-module> -am`, so required reactor prerequisites are built from source rather than fetched as sibling SNAPSHOT artifacts. The reported application build/test result is scoped to the selected module.

**Known limitation:** current worker execution scope is the selected remediation module set. It does not yet independently build and test every canonical module association, including omitted/conflicting occurrences. Those associations remain necessary evidence for collateral analysis. Do not claim complete multi-module validation until the implementation expands execution scope and records per-module results.

Fresh OSV batch reassessment recursively bisects HTTP 400 rejected batches to isolate invalid/unsupported PURLs. Valid components continue to be queried, but any rejected component or remaining transport/protocol failure makes the security reassessment inconclusive. Partial success is never a clean pass.

### Gate evidence UI — PRs #227 and #229

Remediation gate cards and nested evidence now wrap long values within responsive layouts, avoiding horizontal overflow. This is a presentation change and does not alter validation semantics.

**Reference commits**
- PR #223 merge: `034ba7441201c0a24ee1bcb47527a515a8ead657`
- PR #224 merge: `40434c79a2cfed5115112a47120cdc520230e436`
- PR #225 merge: `e99fa09897e0fef917481a4737f0dfa40582bf5a`
- PR #226 merge: `ea1d2ee52854e3e711c149815734950606521dfb`
- PR #227 merge: `e9c9fe4cd580403ddec574e2d4838977104f011e`
- PR #228 merge: `889215322a698349a2b5fee54a3386131321704c`
- PR #229 merge: `e4b8a0fe57be3d49935e3f6f6ad829de6ba7dbc2`

The normative implementation contract is maintained in `docs/architecture/compatibility-validation-v1.md`, with the system-level summary in `docs/architecture/eosa-architecture.md` and decisions D-029–D-031 in `docs/architecture/decisions.md`.


## 2026-12-29 — Authoritative current architecture and implementation state

Reviewed against `main` commit `8cafbefa16a0814899768df9c6ed173a77a552bb` (PR #235). The active compatibility execution path is API → GitHub App workflow dispatch (opaque job ID) → central GitHub Actions → GitHub-hosted runner → build `dashboard/worker.Dockerfile` → isolated worker → terminal `result.json` → separate authenticated API result submission. The API on K3s owns durable job state and PostgreSQL access; the hosted runner/worker does not connect to PostgreSQL. The K3s `eosa-worker-dispatcher` is inactive/rollback-only.

PR #234 fixed compatibility Maven toolchain and OSV finding evidence. PR #235 installed Temurin Java 21 JDK in the worker runtime and verified `java`, `javac`, and Maven. The latest observed validation run `52334579159` passed dependency resolution, conflict checks, selected-module Maven build and 15 unit tests across 3 reports, but fresh OSV reassessment found one advisory for `com.google.guava:guava:33.7.1-jre` (GHSA-xxph-c9ww-hj94 / CVE-2026-102554). This is evidence that the hosted worker executed; it is not a remediation pass.

Maven validation currently captures pre-edit and post-edit effective dependency trees for the selected module using root-reactor `-pl <module> -am`; build/test reporting is selected-module scoped. It does not independently build/test every canonical module association. Maven transitive declaration ownership and shared-owner collateral remain fail-closed when unproven. npm impact/compatibility parity is incomplete; Python, Go, Rust, Yarn and pnpm are discovery-only pending graph collectors.

Occurrence semantics: canonical inventory presence does not establish effective resolution. The graph carries selected/omitted occurrence evidence. A compatibility job requires at least one selected path; an empty selected-path set is rejected before job creation/dispatch. Do not weaken this requirement. For a Kafka-like case where all occurrences are omitted, first inspect the effective Maven dependency tree and mediation evidence; a conflict metadata value is not proof of the selected version.

Operational issue: API OOMKilled behavior during Start Validation and live-vs-manifest memory drift remain a separate investigation. Do not conflate this with HTTP 422 selected-path rejection or blindly apply a manifest that may lower the live limit. See `docs/STATUS.md`, `docs/architecture/eosa-architecture.md`, and decisions D-033–D-037.


### 2026-12-30 — Dependency-path read-model rebuild is manually operated through a Kubernetes Job

**Decision**

For now, run the dependency-path read-model rebuild explicitly as a Kubernetes Job, one assessment at a time. Do not add automatic API Job creation, a queue/controller, or Kubernetes Job RBAC to the API as part of this operating decision. Use a validated API image and the existing PostgreSQL secret. Because the manifest uses a stable Job name, delete the prior completed Job before starting the next assessment.

**Observed validation**

Assessment `51313050530` completed successfully: 2,835 packages, 181,449 associations, 84,276 occurrences and 67,171 descendants in 1,097.1 seconds. Descendant expansion accounted for 903.5 seconds. The Job reached `Complete 1/1` and logged transaction commit.

**Code-path caveat**

This is a documentation/operating decision only. Existing synchronous calls to `rebuild_dependency_path_read_model` from inventory and normalized-graph finalization remain in the API code. Do not claim that normal ingestion has been converted to asynchronous Job execution. Any future move to Job-only execution requires a separate implementation covering completion of expected graph inputs, durable/idempotent scheduling, duplicate suppression, retries/failure reporting, and status visibility.

See [Dependency-path Job runbook](docs/DEPENDENCY_PATH_BACKFILL.md), [consolidated architecture](docs/architecture/eosa-architecture.md), and [decision D-038](docs/architecture/decisions.md).
