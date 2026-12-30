# EOSA architecture decision register

This register consolidates decisions accepted in project discussions and reflected in repository behavior as of 2026-12-24. "Implemented" means visible in the reviewed main branch; "partial" means a constraint is accepted but implementation remains incomplete. It is a decision index, not a replacement for detailed ADRs.

## D-001 — Customer-controlled execution and evidence
**Status:** Accepted direction; prototype partially implements it.  
Source: customer-controlled-execution.md.

Source, credentials, build/test execution, primary evidence, signing keys, and final approval belong in the customer trust zone. Provider-side arbitrary execution is out of scope. Current GitHub Actions and K3s deployment are prototypes; customer-hosted/air-gapped packaging remains future work.

## D-002 — One pinned source identity per assessment
**Status:** Implemented in unified workflow.

Resolve the requested branch/tag to an immutable commit before launching collectors. All jobs, graphs, inventories, findings, impact results, and dashboard records must bind to the same source commit and assessment ID. Mismatched evidence is rejected.

## D-003 — Canonical inventory is the authoritative package population
**Status:** Implemented.

Build the canonical package population from SBOM and dependency observations. Stage 3 OSV must consume that inventory, never independently substitute a scanner's raw package list. Preserve raw observations, reconciliation status, unresolved identities, distinct versions, and ecosystem-aware PURLs.

## D-004 — Exactly one OSV query outcome per canonical package
**Status:** Implemented.

Every canonical package receives exactly one package-level outcome: queried, query_failed, identity_unresolved, or not_supported. A valid zero-advisory result is distinct from failed/unresolved. Never drop a package or turn a query failure into a clean result.

## D-005 — Ecosystem-specific collection and evaluation behind shared contracts
**Status:** Partially implemented.

Maven and npm collectors use their own native semantics and emit normalized graph records. The shared graph schema is a transport contract, not a common resolver. Current integrated graph collection is Maven plus supported npm package-lock v2/v3. Python, Go, Rust, Yarn, and pnpm are discovery-only until tested collectors exist. Maven/npm evaluators preserve unknown semantics as undetermined.

## D-006 — Repository-wide ecosystem discovery
**Status:** Implemented.

Search the entire source repository for project manifests/lockfiles; do not limit npm discovery to one root package-lock.json. Exclude generated/vendor directories and preserve each discovered project path. Discovery evidence must state whether a usable lockfile and collector exist. Discovery is not proof of dependency resolution.

## D-007 — Exact identity reconciliation; no fuzzy package-name joins
**Status:** Implemented principle.

Use validated PURLs and exact ecosystem-aware coordinates. Preserve unresolved and unmatched observations. Do not manufacture module associations from package name alone or collapse different installed versions.

## D-008 — Preserve many-to-many package/module associations
**Status:** Implemented in canonical inventory/read model; remediation scope expanded by project decision.

One canonical package can be used by multiple application modules and have multiple dependency paths. Keep every association, path, scope, and graph reference. Do not select only one module because one path was previously inspected.

## D-009 — Selected and omitted dependency occurrences are both evidence
**Status:** Implemented for Maven graph and impact path traversal.

Retain omitted/conflicting occurrences and reasons in source graph evidence. Selected-path traversal uses selected edges only. A no-selected-path result is not proof that a package is absent or unaffected. Omitted occurrences still matter to remediation scope and conflict analysis.

## D-010 — Separate advisory matching, version assessment, applicability, reachability, and exploitability
**Status:** Implemented as separate fields/concepts; analysis depth varies by ecosystem.

OSV match identifies a package/advisory pair. Version assessment compares the exact installed version to advisory affected ranges/events. Applicability, code reachability, exploitability, runtime loading, and business impact require separate evidence. Unknown/unsupported range semantics remain undetermined.

## D-011 — Finding observation, disposition, and remediation are separate state dimensions
**Status:** Implemented prototype.

Keep assessment observations immutable. Reviewer disposition is needs_review/applicable/not_applicable/accepted_exception. Remediation progress is not_started/planned/in_progress/fixed/retest_pending/verified/reopened. Missing from a later scan never auto-closes a finding. A fixed change is not verified until retest evidence is reviewed. Reappearance can reopen a verified finding.

## D-012 — Candidate discovery is not a recommendation
**Status:** Implemented.

Registry metadata and OSV fixed events identify candidate versions only. A fixed version may be incompatible with the selected application/module. Compatibility validation is required; recommendation remains null until human review.

## D-013 — Compatibility validation runs outside the API
**Status:** Implemented prototype.

FastAPI creates/records jobs and validates submitted results. A separate dispatcher claims jobs and creates disposable Kubernetes Jobs. The API never executes application build scripts. Workers are allowlisted, resource-limited, non-root, short-lived, and submit job-scoped authenticated evidence.

## D-014 — Compatibility validation must cover every canonical module association
**Status:** Accepted requirement; current implementation incomplete.

For a package associated with multiple modules, resolve every module's dependency path, declaration owner, scope, and selected/omitted occurrence. Determine whether one shared owner controls multiple paths or distinct edits are required. Validate all affected modules and preserve original/candidate graphs. If owner cannot be proven, remain inconclusive; never force an unscoped transitive override.

### Reference case: com.rabbitmq:amqp-client
Canonical inventory associates this package with:
1. nifi-code-coverage
2. nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors

The first association has an omitted/conflicting occurrence through metrics-graphite; the second has a selected path through nifi-graph-test-clients → janusgraph-core → metrics-graphite. Both associations belong in remediation scope.

## D-015 — Respect Maven module POM and parent ownership
**Status:** PR #167 merged; broader transitive ownership remains incomplete.

The selected module's own POM is always the starting point. An empty <relativePath/> disables local parent lookup: retain the selected module POM, stop local parent traversal, and allow edits only to declarations/properties demonstrably owned in that chain. Do not fabricate, fetch, or edit an external parent. If dependency ownership is inherited externally or is transitive with no local declaration, fail closed and report the exact unresolved owner/path.

PR #167 fixes empty-relativePath handling. It does not resolve the amqp-client transitive owner across both module associations. The next implementation must resolve the actual upstream owner(s), establish whether one change safely covers both paths, and validate every affected module.

## D-016 — Compatibility verdict requires evidence from all required checks
**Status:** Implemented contract; worker ecosystem coverage is limited.

Required checks: dependency_resolution, dependency_conflicts, build, unit_tests, security_reassessment. Missing required evidence is inconclusive; any failed required check fails. Integration tests and API compatibility are optional checks and may produce warnings. A passed result is recommendation-eligible only; human approval is still required. Preserve baseline and candidate evidence.

## D-017 — API control plane is separate from compatibility execution
**Status:** Superseded runtime detail; active model is GitHub Actions (PR #184, refined by PRs #206–#207).

The API owns authentication, assessment/job context, persistence, dashboard, GitHub App dispatch, result validation and job lifecycle. The central GitHub Actions workflow runs the isolated compatibility worker container on a GitHub-hosted runner. The worker has no direct database access and writes a terminal result file; a separate workflow step submits it to the API using a short-lived job-scoped token. The legacy K3s dispatcher/Job implementation is inactive and retained for rollback only.

## D-018 — Immutable source assessments; derived dashboard read model
**Status:** Implemented.

Retain source assessment documents as durable evidence. PostgreSQL relational inventory/advisory tables are a derived read model for search/filter/pagination. Schema migration and bounded backfill are separate operations. Backfill must be idempotent/controlled, preserve source documents, and reconcile table counts before scaling to more assessments.

## D-019 — Separate graph snapshots from finding-register state
**Status:** Implemented.

Large graph snapshots are persisted independently from the finding register. Validate graph schema, source commit, collection completeness, module coverage, and integrity before accepting. Duplicate identical upload is idempotent; conflicting content for the same assessment identity is rejected. Current graph snapshot storage is JSON; large-scale indexing/object storage is a future scaling option.

## D-020 — Chunked authenticated ingestion; no direct database access from CI
**Status:** Implemented.

GitHub Actions uploads canonical inventory/findings and graph/evidence through authenticated API endpoints in bounded chunks. CI never connects directly to PostgreSQL. Keep API token, browser OIDC credentials, and worker/dispatcher tokens separate. Do not put secrets in source control or assessment artifacts.

## D-021 — Existing PostgreSQL instance is reused
**Status:** Accepted deployment constraint.

Use the existing PostgreSQL StatefulSet/service/PVC in namespace eosa-postgres and database eosa. Do not create a second database StatefulSet or PVC for the API. API runs in eosa-api. Compatibility execution is currently in central GitHub Actions; legacy dispatcher/Job manifests in eosa-workers are inactive rollback artifacts. Do not delete/recreate the existing PVC. Local-path storage is node-local and requires off-node backup/restore validation.

## D-022 — No automated dependency merge, risk acceptance, or finding closure
**Status:** Accepted and enforced by current design.

EOSA can produce candidate patches and validation evidence, but it must not auto-merge, approve a risk exception, or close a finding based solely on scan absence, fixed-version metadata, a passing build, or a graph change.

## D-023 — Evidence integrity is not evidence correctness
**Status:** Accepted.

Record source identity, tool versions, policy/schema versions, timestamps, artifact paths and SHA-256 digests. Customer-side signatures can prove origin/integrity after signing. Hashes/signatures do not prove scanner correctness, complete coverage, applicability, or software security.

## D-024 — Fail closed on incomplete or ambiguous evidence
**Status:** Implemented across key stages; cross-stage final gate remains to be completed.

Incomplete graph, failed modules, unresolved reactor dependencies, mismatched commits, duplicate/missing package outcomes, unknown ownership, unsupported range semantics, or missing required compatibility checks must remain explicit failure/inconclusive states. Never report them as clean/pass.

## Superseded or stale documentation

Some existing documents describe earlier milestones, including the initial OSV-Scanner prototype and older finding-triage workflow. Retain them as historical/component references, but use [consolidated architecture](eosa-architecture.md) and this register for the current system model. Update detailed documents when their component contract changes.


## D-025 — Compatibility orchestration is dispatched to central GitHub Actions
**Status:** Implemented in PR #184; end-to-end runtime validation pending.

The API persists the compatibility job and dispatches `.github/workflows/compatibility-validation.yml` through a GitHub App installation token. The dispatch payload contains only the opaque job ID. The workflow obtains the captured job context from an authenticated API callback, executes the existing worker container on a GitHub-hosted runner, and submits job-scoped evidence to the API. The API does not execute application build scripts. This replaces the K3s dispatcher as the normal compatibility execution mechanism.

The workflow's successful dispatch is not proof of a successful validation. A controlled job must demonstrate workflow start, worker execution, result submission, API aggregation, and dashboard evidence before the path is considered end-to-end validated.

## D-026 — Retain the K3s dispatcher definition but keep it inactive
**Status:** Operationally applied on 2026-12-26; repository cleanup/retirement documentation required.

The legacy `eosa-worker-dispatcher` Deployment in namespace `eosa-workers` was scaled to zero after PR #184 deployment. It was observed polling the legacy `/api/internal/compatibility/claim` endpoint and receiving 401 responses. Its Deployment manifest is retained for deliberate rollback; it must not be presented as the active execution topology. Do not remove its manifest or namespace resources until the GitHub Actions path has passed end-to-end validation and rollback requirements are reviewed.

## D-027 — Separate GitHub workflow callback identity from job result identity
**Status:** Implemented with hardening gap.

The GitHub App installation token is used by the API to dispatch the workflow. A shared callback bearer secret authenticates workflow-start/failure callbacks. The API issues a separate short-lived, job-scoped worker token for result submission and stores only its hash. Do not conflate these credentials. The shared callback secret is a current trust-boundary limitation; GitHub OIDC token verification remains a hardening item. Never put credential values in repository documentation, logs, or artifacts.


## D-025 — Remediation is advisory-scoped, occurrence-aware, and reuses assessment evidence

**Status:** Accepted product and architecture decision; implementation work remains.

EOSA is an advisory-driven remediation platform, not a general dependency-upgrade bot. A dependency occurrence is eligible for a POM edit only when (1) its installed version is affected by an applicable selected advisory, (2) the occurrence is selected/effective in the dependency graph, and (3) the actual Maven declaration/property owner is proven and its full impact scope is understood. A newer published version or a graph version difference alone is not a reason to upgrade.

**Reuse existing evidence; do not reinvent it.** Remediation Intelligence and the assessment already expose canonical package identity and installed version, package/advisory matches and affected-version evidence, candidate versions with per-advisory assessments and publication metadata, and Dependency Graph Explorer module/occurrence/path/resolution evidence. Compatibility jobs should bind immutable references or snapshots/digests of these records. Do not build parallel advisory matching, candidate ranking, canonical inventory, or dependency graph implementations. The worker may independently verify facts against the pinned source and resolved Maven trees.

**Occurrence and edit rules**
- Selected and advisory-affected occurrences may be considered for remediation after ownership is proven.
- Omitted/conflicting occurrences remain evidence and validation scope, not automatic edit targets.
- Selected but advisory-unaffected occurrences must not be upgraded.
- A shared upstream owner must be evaluated against every path/module it controls. If its change would affect omitted or unaffected occurrences, prove that the collateral effect is acceptable and record it; otherwise make no edit and return inconclusive.
- Never use a blind module-level dependencyManagement override to compensate for unknown transitive ownership.

**Conflict-analysis rule:** expected, advisory-driven version changes are not conflicts merely because original and candidate graphs differ. Conflict analysis must detect unintended mediation, incompatible constraints, unresolved dependencies, unexpected additions/removals and collateral changes. Preserve and explain expected graph changes separately from actual conflicts.

**Compatibility job contract gap:** current job creation accepts the candidate version and captures canonical dependency context, but must also bind the selected advisory IDs and the candidate's per-advisory affected/fixed assessment (or immutable evidence references/digests). The worker must not reconstruct advisory scope later from mutable dashboard state. Missing or ambiguous advisory evidence is inconclusive.

**Reference case:** com.rabbitmq:amqp-client in NiFi. nifi-graph-processors is the selected occurrence; nifi-code-coverage is omitted/conflicting. The selected occurrence is the only initial edit candidate, and only if affected by the selected advisory. The omitted occurrence remains in validation scope. A shared upstream owner cannot be changed without proving and recording its impact on both paths.

See [Compatibility validation contract](compatibility-validation-v1.md) for the six-stage execution model, reuse map, eligibility matrix, conflict semantics and required evidence.

## D-016 — Preserve dependency scope from occurrence evidence
**Status:** Implemented in PR #200.

Scope is an occurrence/edge property, not a property inferred from a package or module label. The API resolves it from explicit graph edge scope, edge attributes, or the raw Maven target coordinate; canonical association scope is a fallback. Preserve raw Maven scope values (for example, compile and test) in compatibility context. Apply the same extraction to target and related-version occurrences. If scope is not supported by evidence, leave it unknown; do not guess. Regression coverage exercises coordinate-derived scope when an edge omits its explicit scope field.


## D-028 — Ordered remediation gates and one terminal evidence submission
**Status:** Implemented in PRs #206 and #207; real-job end-to-end acceptance remains in progress.

The worker is the sole authority for compatibility gate decisions. The required sequence is advisory eligibility; dependency ownership and collateral-consumer preflight; candidate edit and resolved-graph integrity; dependency resolution/conflict analysis; and selected-module builds and meaningful tests. Fresh SBOM generation and OSV security reassessment are separate security-posture workflows, not compatibility gates. GitHub Actions orchestrates preparation and reporting but must not present post-hoc JSON readers as gate execution.

The worker writes one terminal `result.json`. A separate Actions step submits it to EOSA only after worker execution has reached a terminal state. Submission acceptance means the API accepted the evidence document, not that remediation passed. Actions then publishes the authoritative summary/artifact and enforces the conservative aggregate. Any missing, ambiguous, unsupported, inconclusive, not-run or not-configured required evidence is not a pass. A green workflow is not a remediation verdict.

The worker must preserve completed checks/evidence if a later gate stops; unreached checks are explicitly `not_run`. Maven ownership and all collateral consumers must be preflighted before the first POM edit. Dependency paths show transitive presence but do not prove editable ownership. No blind `dependencyManagement` override is allowed. A technical pass is eligible for human review only; no automated merge, approval, risk acceptance or finding closure follows.


## D-029 — Gate 3 compares equivalent effective Maven reactor graphs

**Status:** Implemented in PRs #224–#226.

The immutable assessment graph remains authoritative for package identity, source-commit binding, module associations, selected/omitted occurrence scope, and installed-version evidence. It is not a direct effective Maven dependency-tree baseline because it can retain conflict-loser versions and duplicate observations that Maven mediation omits.

For the selected application module, capture a fresh pre-edit Maven reactor dependency tree and compare it with a post-edit tree generated using the same pinned plugin, root reactor POM, selected-project extraction, parser, and normalization. The pre-edit Maven target version must equal the selected occurrence's assessment-installed version. The candidate tree must resolve exactly to the requested candidate, with no unrelated effective graph changes. A baseline mismatch, failed resolution, or missing selected-project section is inconclusive and prevents edits or a pass.

The Gate 3 evidence fields `expected_installed` and `expected_candidate` are scoped to the selected module/occurrence. The former comes from immutable selected occurrence evidence; the latter is the requested candidate. Actual pre-edit and candidate Maven resolution are recorded separately and must match those expectations.

## D-030 — Selected-module reactor execution and conservative OSV batch handling

**Status:** Implemented in PR #228; full multi-module remediation coverage remains incomplete.

Maven build/test commands run from the pinned repository root with `-pl <selected-module> -am`. Reactor prerequisites are built from source, while the reported application build/test result and test reports are scoped to the selected application module.

The current worker execution scope is the selected remediation module set; it does not claim that every canonical module association has independently passed build/test. Omitted/conflicting associations remain evidence and collateral-analysis scope. This limitation must be explicit in architecture and UI claims until additional associated modules are validated.

Fresh OSV reassessment recursively bisects HTTP 400 rejected batches so malformed/unsupported PURLs can be isolated while valid components continue. Any rejected component or remaining transport/protocol failure makes reassessment inconclusive. Partial query success must never be represented as a clean security result.

## D-031 — Remediation gate evidence must remain readable at responsive widths

**Status:** Implemented in PRs #227 and #229.

Nested gate evidence, long Maven coordinates, module paths, and diagnostic values must wrap within responsive gate cards without forcing horizontal overflow. Use two columns at intermediate widths with the third gate spanning the row, and a single-column stacked layout on narrow screens. This is a presentation invariant only; it does not change evidence requirements or verdict semantics.


## D-033 — GitHub Actions is the active compatibility execution plane (2026-12-29)

**Status:** Accepted / implemented. **Supersedes:** K3s dispatcher as the normal compatibility execution mechanism.

The EOSA API remains the durable job-control and evidence-persistence plane on K3s. It persists immutable job context and dispatches central `.github/workflows/compatibility-validation.yml` through a GitHub App using an opaque job ID. A GitHub-hosted runner retrieves the captured context, builds the worker from `dashboard/worker.Dockerfile`, runs the isolated worker, submits terminal evidence in a separate workflow step, and publishes/enforces the authoritative result. The legacy `eosa-worker-dispatcher` Deployment and K3s Job manifests are retained only for rollback/reference and must not be scaled up or used for normal validation.

**Consequences:** API and worker images are separate release artifacts. The active Actions run builds the worker Dockerfile and does not pull the published GHCR worker image as its execution prerequisite. PostgreSQL is accessed only by the API. A green workflow or successful result submission is not a remediation pass; missing/inconclusive checks block approval and human review remains mandatory.

## D-034 — Compatibility evidence is occurrence- and advisory-scoped (2026-12-29)

**Status:** Accepted / implemented in the current validation contract.

Canonical inventory establishes package identity/version and module associations. The dependency graph enriches those associations with exact occurrences, paths, scopes and selected/omitted resolution state. Candidate version discovery is not an instruction to upgrade. Compatibility edits require an affected installed version for the bound advisory, a candidate supported as not affected for all bound advisories, a selected/effective occurrence, proven declaration/property ownership, and understood collateral scope. Omitted/conflicting occurrences are retained as evidence but are not ordinary active dependency targets. If no selected path exists, job creation is rejected before GitHub dispatch; do not weaken that guard to force workflow execution.

**Consequences:** A declared version, inventory presence, conflict metadata or newer registry release alone does not establish the effective resolved version or justify an upgrade. Establish Maven's effective dependency tree and exact mediation result first.

## D-035 — Selected-module Maven validation scope must be stated explicitly (2026-12-29)

**Status:** Accepted / current implementation boundary.

The worker captures equivalent pre-edit and post-edit effective Maven reactor dependency trees for the selected application module, using the repository root and `-pl <selected-module> -am`. Reactor prerequisites may be built, but build/test results are scoped to the selected application module. Other canonical module associations, including omitted/conflicting occurrences, remain relevant to ownership and collateral analysis; the current worker does not claim to independently build and test every associated module.

**Consequence:** Documentation and UI must not claim complete multi-module validation until per-module execution and evidence exist for every required association.

## D-036 — Java 21 is part of the compatibility worker toolchain (2026-12-29)

**Status:** Implemented in PR #235 (`8cafbefa16a0814899768df9c6ed173a77a552bb`).

The worker image uses a Python 3.12 runtime with a Temurin Java 21 JDK copied into the runtime image, exposes `JAVA_HOME` and `PATH`, and verifies `java`, `javac` and Maven. This is a worker-runtime requirement; it does not mean the EOSA API container requires Java.

## D-037 — API Start Validation memory failures are separate from validation preconditions (2026-12-29)

**Status:** Operational investigation open.

An observed API pod termination with `OOMKilled` (exit 137) occurred during Start Validation use, and live resource settings differed from the repository deployment manifest. This must be investigated separately from deterministic request rejections such as HTTP 422 for an empty selected-path set. Do not lower the live memory limit by blindly applying a stale manifest. Capture request-scoped memory behavior, inspect previous container logs and reconcile deployment configuration before changing resources.


## D-038 — Operate dependency-path read-model rebuilds through an explicit Kubernetes Job for now

**Status:** Accepted operating decision; manual Job path implemented. Automatic orchestration is deferred.

The dependency-path read model is derived data and can be expensive to rebuild. For now, an operator explicitly runs `deploy/k3s/eosa-dependency-path-backfill-job.yaml` for one assessment at a time, using a validated API image. The Job uses the canonical rebuild CLI, the existing PostgreSQL secret, and a single-assessment transaction. The stable Job must be deleted before another assessment is run. Operators inspect logs/status and verify representative dependency paths after completion.

No automatic Job creation, controller, queue, or API Kubernetes RBAC is introduced by this decision. The API backfill endpoint remains HTTP 410. The observed run for assessment `51313050530` completed in about 18 minutes 17 seconds for 2,835 packages.

**Explicit caveat:** existing synchronous calls to `rebuild_dependency_path_read_model` from inventory and normalized-graph finalization remain in application code. This decision and its documentation do not remove or replace those calls. The manual Job is an operational rebuild path, not yet the sole execution path. A future automation change must define graph-input completion, durable/idempotent scheduling, duplicate suppression, failure/retry behavior, and status visibility before moving all rebuilds out of ingestion finalization.

See [Dependency-path Job runbook](../DEPENDENCY_PATH_BACKFILL.md).


## D-039 — Separate compatibility validation from security reassessment

**Status:** Implemented in the compatibility validation contract.

Compatibility validation establishes advisory-specific candidate eligibility, declaration ownership, execution integrity, dependency resolution/conflict behavior, and selected-module build/unit-test results. It does not generate a candidate SBOM or query OSV. Security posture remains independently assessed through the repository/release SBOM and OSV assessment path. Findings from those assessments must be ingested into Remediation Intelligence with assessment and source-commit provenance. A successful compatibility result must never be represented as a security-clean release.
