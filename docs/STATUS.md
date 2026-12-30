# Project Status

**As of:** 2026-12-27  
**Baseline:** Repository main branch reviewed for the consolidated architecture documentation.

## Current product architecture

EOSA now has an integrated assessment and dashboard prototype:

- Unified NiFi GitHub Actions workflow pins one immutable source commit and fans out Syft SBOM generation, Maven dependency graph collection, and whole-repository ecosystem discovery.
- Canonical inventory reconciles SBOM and dependency observations into an assessment-scoped package population.
- Maven and supported npm package-lock v2/v3 projects produce normalized dependency graphs and module associations. Python, Go, Rust, Yarn, and pnpm are discovered but do not yet have integrated graph collectors.
- Direct OSV assessment queries every canonical package exactly once and records explicit query outcomes plus advisory-level installed-version assessments.
- Maven impact analysis maps findings to exact module-local selected dependency paths while preserving omitted/conflicting occurrences. npm module attribution exists; equivalent npm impact analysis remains incomplete.
- Authenticated chunked ingestion feeds the FastAPI dashboard/API. PostgreSQL stores assessment/finding data, graph snapshots, and the derived inventory/advisory read model.
- Finding disposition and remediation lifecycle are separate. Candidate version discovery is separate from compatibility validation.
- Compatibility jobs are dispatched by the API to the central GitHub Actions workflow through a GitHub App. A GitHub-hosted runner builds and executes the isolated worker container; the API does not execute application build scripts. The legacy K3s dispatcher is inactive/rollback-only.
- API and worker container images are built/published separately.

See [Consolidated EOSA Architecture](architecture/eosa-architecture.md) and [Architecture Decision Register](architecture/decisions.md) for the complete architecture, diagrams, decision rationale, and implementation matrix.

## Key constraints and open work

1. Complete Maven transitive dependency ownership resolution across every canonical module association. PR #167 fixes empty Maven relativePath handling but does not solve the amqp-client ownership case across nifi-code-coverage and nifi-graph-processors.
2. Extend impact analysis and compatibility validation to npm and additional ecosystems.
3. Implement graph collectors for Python, Go, Rust, Yarn, and pnpm; until then discovery results are coverage evidence only.
4. Complete cross-stage evidence finalization checks and dashboard/read-model reconciliation.
5. Improve worker private-repository support, FQDN egress restrictions, interrupted-job lease recovery, and full SBOM artifact retention.
6. Maintain customer-controlled execution, evidence custody, and human approval as trust-boundary requirements.

## Operational reminders

- Use the existing PostgreSQL instance in namespace eosa-postgres and database eosa; do not create another PostgreSQL StatefulSet/PVC.
- GitHub Actions must call the authenticated EOSA API over HTTPS and must never connect directly to PostgreSQL.
- Inventory read-model backfill is a separate bounded operation. Preserve source assessment documents and reconcile read-model counts before processing additional assessments.
- Do not treat missing findings in a later assessment as closed or verified.
- Do not treat a candidate version, successful build, dependency graph change, or selected dependency path as proof of compatibility, applicability, reachability, or exploitability.
- Compatibility validation must cover all canonical module associations and fail closed when declaration ownership is ambiguous.

## 2026-12-27 — Compatibility dependency scope evidence

The API now preserves occurrence scope using explicit graph edge scope, edge attribute scope, or the raw Maven target coordinate's trailing scope. Canonical association scope metadata is used only as a fallback. Raw Maven values such as compile and test are retained; scope is never inferred from a module name or path position. This behavior applies to remediation-target occurrences and related-version context-only occurrences. A regression test verifies coordinate-based scope recovery when the edge itself has no scope field.

The amqp-client validation after PRs #198 and #199 showed the intended evidence join: canonical inventory supplies package versions and module associations; the dependency graph supplies paths and selected/omitted status. The 5.38.0 occurrences in nifi-code-coverage and related modules are displayed as context only, while the 5.35.0 target occurrences retain their actual graph resolution status. This is evidence-context correctness, not proof of Maven declaration ownership or compatibility.

### Advisory-bound compatibility remediation

- Compatibility jobs now capture advisory evidence bound to exact canonical package identity.
- Worker eligibility gate requires installed-version affected status and candidate-version not-affected status for every bound advisory.
- Missing/undetermined advisory evidence blocks source edits.
- Maven transitive dependencies without a proven declaration/property owner fail closed; no speculative dependencyManagement override is inserted.
- Shared-property collateral impact remains a follow-up requirement before shared-owner edits can be considered fully scoped.


## Ordered compatibility execution correction

The worker now preserves completed gate outcomes and evidence when a later stage stops. GitHub Actions no longer presents post-hoc JSON readers as independent gate execution steps; it publishes the authoritative worker decision after terminal result submission. Maven owner/collateral checks are preflighted before any POM edit. Transitive dependency paths are included in ownership diagnostics when no editable owner is proven; no speculative override is inserted.


## 2026-12-27 — Compatibility workflow architecture and gate lifecycle

PR #207 (merge commit `bd63e4206370f3b69f75704a29dc34648a9ed5ec`) is the current documentation/implementation baseline for ordered compatibility execution. API dispatches central GitHub Actions; Actions builds the isolated worker image and runs it on a GitHub-hosted runner. The worker writes terminal `result.json`; a separate Actions step submits it to EOSA; Actions then publishes the summary/artifact and enforces the final decision. K3s dispatcher/Job execution is inactive and rollback-only.

The worker owns the actual ordered decisions: (1) exact advisory eligibility, (2) dependency declaration/property ownership plus collateral-consumer preflight, (3) candidate graph integrity, followed by dependency resolution/conflict checks, affected-module builds/tests and fresh SBOM/security reassessment. Completed gate evidence is preserved if a later gate stops; unreached checks are `not_run`. API acceptance and green workflow completion are not remediation passes. Missing/inconclusive evidence is never a pass; human approval remains mandatory.

Maven owner/collateral scope must be fully preflighted before the first POM edit. A transitive dependency path is diagnostic evidence, not proof of an editable owner. No speculative module-level `dependencyManagement` override is allowed. The NiFi `com.rabbitmq:amqp-client` transitive owner remains unresolved; the next real-job test must verify Gate 1 evidence survives a Gate 2 stop and that no source edit occurs when ownership is inconclusive.

See [Compatibility validation contract](architecture/compatibility-validation-v1.md), [Consolidated architecture](architecture/eosa-architecture.md), and [Decision register D-028](architecture/decisions.md).


## 2026-12-27 — Reuse assessment graph and restrict Maven edit scope

The worker now consumes the normalized dependency graph baseline captured in the immutable assessment context instead of resolving the original Maven dependency tree again. It resolves candidate trees only after a permitted edit and compares them with the captured baseline. A missing, incomplete or commit-mismatched baseline is inconclusive.

For transitive Maven dependencies, a module-scoped override is allowed only when occurrence enumeration is complete, all occurrences in the selected module are selected, the installed version matches the captured occurrence, and no other reactor module inherits that POM. All selected owners are preflighted before edits. Candidate verification checks selected modules resolve the candidate, omitted modules preserve their assessed versions, and unrelated graph changes are rejected. The NiFi case remains subject to the actual Actions run and its ownership evidence; this implementation does not presume the override preconditions are satisfied.


## Selected-module-only GitHub Actions execution

The full assessment dependency context remains stored in EOSA. The API creates a versioned selected-module projection for GitHub Actions containing only selected module paths, selected occurrence paths and selected-module graph baselines. Omitted modules and their dependency paths are not sent to the worker or displayed as worker remediation context.

Worker module discovery, candidate graph verification, builds and tests are limited to selected modules. Existing Maven parent/reactor inheritance and collateral-consumer checks remain mandatory to prove the selected-module edit cannot affect non-selected modules. If that boundary is not proven, Gate 2 stops inconclusively without editing.


### GitHub Actions summary versus worker payload

The GitHub Actions Remediation Context Summary must continue to render the complete immutable context returned by EOSA, including selected and omitted occurrences, competing package versions, dependency paths, module counts, advisory evidence and the execution plan. The worker container receives a separate `eosa.selected-module-remediation-context.v1` projection containing only explicitly selected remediation modules and their selected occurrence/path evidence. Do not use the worker projection as the source for the Actions Summary.


## 2026-12-29 — Current implementation baseline (main `8cafbefa16a0814899768df9c6ed173a77a552bb`)

This entry supersedes earlier status summaries where they describe the former K3s dispatcher as active or imply that compatibility validation has not yet been exercised end to end.

### Chronological implementation milestones

| Period / milestone | Implementation outcome | Current interpretation |
|---|---|---|
| Initial assessment slice | NiFi-focused GitHub Actions assessment using pinned scanners, SBOM generation, finding normalisation and evidence artifacts. | Historical foundation; now expanded into the unified assessment pipeline. |
| Unified inventory and graph | Pinned-source Syft collection, Maven graph collection, ecosystem discovery, canonical inventory reconciliation, direct OSV assessment and authenticated dashboard ingestion. | Implemented for the supported workflow; graph/impact coverage remains ecosystem-asymmetric. |
| Maven/npm graph and inventory | Maven and npm package-lock v2/v3 graph collection and canonical associations; Python/Go/Rust/Yarn/pnpm discovery only. | Do not describe discovery as graph-resolution support. |
| Dashboard and remediation intelligence | PostgreSQL-backed assessment, inventory, advisory, graph and remediation views; candidate discovery separated from compatibility execution. | Prototype platform; not a production multi-tenant assurance service. |
| Compatibility job orchestration — PR #184 | API persists immutable job context and dispatches central GitHub Actions using a GitHub App; hosted runner builds/runs worker container. | Active path. K3s dispatcher is 0 replicas / rollback-only. |
| Ordered worker gates — PRs #206–#207 | Worker-owned ordered gates, preservation of completed evidence on later stop, separate terminal-result submission and final workflow enforcement. | Active execution contract; green workflow/result acceptance is not automatically a remediation pass. |
| Advisory-scoped remediation and Maven ownership | Gate 1 advisory eligibility; Gate 2 declaration/property provenance and collateral preflight; Gate 3 candidate graph integrity. | Fail closed when advisory scope, ownership, or impact cannot be proven. |
| Maven resolver correctness — PRs #221–#226 | Resolve Maven built-in project/pom coordinates and imported BOM provenance; capture equivalent pre-edit/post-edit effective reactor trees; compare selected module's effective graph. | Selected-module scope; not yet full independent execution for every canonical association. |
| Build/test and OSV hardening — PR #228 | Root-reactor `-pl <selected-module> -am` build/test; recursive bisection of rejected OSV batches; any rejected/failed component keeps reassessment inconclusive. | Implemented; selected application module reporting with reactor prerequisites. |
| Evidence UI — PRs #227/#229 | Responsive gate evidence layout and wrapping of long coordinates/diagnostics. | Presentation-only; no change to gate semantics. |
| Worker Java/Maven and OSV evidence — PR #234 | Compatibility worker Maven toolchain and OSV finding evidence fixes. | Merged; see PR #234 and associated workflow evidence. |
| Java 21 worker toolchain — PR #235 | Worker Dockerfile installs Temurin Java 21 JDK and verifies `java`, `javac`, and Maven. | Merged; worker image published for merge SHA `8cafbefa16a0814899768df9c6ed173a77a552bb`. |

### Latest observed compatibility validation

GitHub Actions run [#52334579159](https://github.com/mountaingoat-oss/enterprise-open-source-assurance/actions/runs/52334579159) exercised the hosted-runner worker after the Java 21 toolchain fix. Dependency resolution, dependency-conflict checks, selected-module Maven build, and unit tests passed (3 reports, 15 tests). Fresh OSV reassessment did not pass: it found one advisory match for `com.google.guava:guava:33.7.1-jre` (GHSA-xxph-c9ww-hj94 / CVE-2026-102554). This run demonstrates worker execution and gate evidence, not a successful remediation. Do not infer a fixed version for a Maven variant from an OSV event for a different variant without verifying the advisory's affected-package semantics and registry evidence.

### Current dependency-occurrence semantics

Canonical inventory records package identity/version and module associations. The dependency graph adds occurrence-level paths, scope and resolution status. A package can be present in inventory while every associated occurrence is omitted by Maven mediation. Such occurrences remain useful remediation/collateral evidence but do not establish the effective dependency. Compatibility validation currently requires at least one selected path; a request with zero selected paths is rejected before a job is created or GitHub Actions is dispatched. Do not weaken this gate to make the button dispatch. First establish the effective Maven-resolved version and the reason each occurrence was omitted. A conflict field alone is not proof of the selected package version.

### Current implementation position

**Implemented:** unified NiFi assessment orchestration; canonical inventory; direct OSV package queries and version assessment; Maven and npm graph collection at the documented levels; PostgreSQL-backed dashboard/read models; finding/remediation lifecycle; candidate version intelligence; API-to-GitHub Actions compatibility dispatch; isolated worker execution; ordered gates; Maven ownership/provenance checks; selected-module Maven graph/build/test validation; fresh OSV reassessment; structured evidence submission and UI.

**Partial / constrained:** Maven compatibility execution is selected-module scoped; additional associated modules and omitted occurrences remain in evidence/collateral analysis but are not all independently built/tested. Maven transitive declaration ownership and shared-owner collateral remain fail-closed where not proven. npm impact and compatibility parity is incomplete. Python, Go, Rust, Yarn and pnpm are discovery-only pending graph collectors. Customer-hosted/air-gapped execution, private source checkout, stronger callback identity, robust interrupted-job recovery, and production-grade multi-tenant controls remain outstanding.

**Known operational issue:** the API has previously been observed OOMKilled during Start Validation requests, with live deployment resource settings differing from the repository manifest. Treat this as a separate API request/memory investigation; do not conflate it with a deterministic HTTP 422 selected-path rejection. Reconcile live configuration before applying resource manifests.

See [`architecture/eosa-architecture.md`](architecture/eosa-architecture.md) for the authoritative topology and [`architecture/decisions.md`](architecture/decisions.md) for durable decisions and constraints.


## 2026-12-30 — Dependency-path read-model operation

The dependency-path read model is now populated and queryable for assessment `51313050530`. The historical/manual Kubernetes Job completed successfully using API image `ec52a08002837e8a0c9d5e904bd189ab47c7e537`.

Observed completed backfill:
- 2,835 canonical packages and 181,449 package associations.
- 2 normalized graph ecosystems, 7,088 graph nodes, and 186,954 graph edges.
- 84,276 occurrences and 67,171 descendants persisted.
- 1,097.1 seconds total computation (about 18 minutes 17 seconds), with 2.58 packages/second.
- Computation timing: 94.5 seconds enumeration, 903.5 seconds descendant expansion, and 96.9 seconds persistence.
- Kubernetes Job reached `Complete 1/1`; logs recorded transaction commit.

PRs #237–#242 established the dependency-path read model and improved backfill execution. PR #242's reusable occurrence-enumeration index materially reduced the enumeration cost in this observed run. Descendant expansion remains the dominant cost (about 82% of measured computation time); do not assume the current duration will scale linearly to substantially larger graphs.

**Operating decision:** use the explicit Kubernetes Job for assessments that need a dependency-path read-model rebuild. Run one assessment at a time, use a validated API image, and verify representative results. There is no automatic per-assessment Job creation or controller at this stage.

**Code-path caveat:** this documentation decision does not change application code. Existing calls to `rebuild_dependency_path_read_model` in inventory and normalized-graph finalization remain in place. The manual Job is therefore an operator-controlled rebuild path, not yet a replacement for all synchronous finalization behavior. A future implementation must remove/replace those synchronous calls and add durable, idempotent Job orchestration only after graph-input completion is defined.

See [Dependency-path read-model rebuild Job](DEPENDENCY_PATH_BACKFILL.md).


### Release management module — initial implementation

The Release Management workspace introduces a release portfolio in EOSA. A release records a product, source repository, target branch, baseline commit, description, status, and creator. Existing finding/remediation records can be assigned to a release without duplicating the underlying finding record.

Initial scope is deliberately limited to release registration and remediation assignment. It does not write to source repositories, create GitHub pull requests, dispatch compatibility validation, or initiate release reassessment. Those integrations require separate evidence and approval boundaries and are not implied by an assignment.

The first intended release is Apache NiFi Release 1 in `mountaingoat-oss/nifi`, targeting `eosa/release-1`, based on source commit `052c642584c4762ef88ea272d8fbafab3f61fabe`. Assignment status is distinct from validation and integration status; an assigned remediation is not considered validated or merged.


## Release Management — GitHub branch creation

The Release Management create operation now validates a full 40-character base commit against the specified application repository and creates the requested target branch at that exact commit through the EOSA GitHub App. The API rejects another release record for the same repository and target branch with HTTP 409. The UI links to the resulting GitHub branch. This creates a branch only; it does not push remediation changes, open a pull request, run compatibility validation, or create a GitHub Release/tag.

Operational prerequisite: the EOSA GitHub App installation must include each target application repository and have repository **Contents: read and write** permission. The App's private key and installation ID continue to come from the existing EOSA GitHub App environment configuration. If the App lacks access, release creation fails rather than silently creating a database-only release.
