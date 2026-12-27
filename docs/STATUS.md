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
