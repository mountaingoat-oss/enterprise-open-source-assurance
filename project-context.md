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
