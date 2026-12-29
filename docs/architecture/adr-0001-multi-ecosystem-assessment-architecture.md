# ADR-0001: Multi-ecosystem assessment architecture

- **Status:** Accepted architecture invariants; ecosystem-neutral target is partially implemented
- **Date:** 2026-12-22
- **Decision owners:** EOSA maintainers
- **Scope:** Unified source assessment, dependency graph collection, canonical inventory, vulnerability assessment, impact evidence and retained artifacts

## Context

The current unified assessment workflow pins a source revision, runs Syft SBOM generation and a batched Maven dependency graph collection in parallel, reconciles those inputs into a canonical inventory, runs direct OSV assessment against that inventory, and persists assessment data and the Maven graph.

This provides a useful baseline, but ecosystem coverage is uneven:

- Inventory discovery and OSV querying are designed around canonical packages and can represent multiple ecosystems.
- The integrated module-aware dependency graph collector is Maven-specific.
- The current version applicability evaluator is Maven-specific.
- The current vulnerability-to-module impact implementation has Maven-specific assumptions.
- A package appearing in an SBOM does not establish its owning application module, dependency scope, or root-to-package dependency path.

EOSA needs an architecture that supports multiple package ecosystems without pretending their package managers have identical resolution semantics.

## Decision

Adopt the following target assessment stages.

### Stage 0 — Source identity and assessment context

Create one immutable assessment context containing:

- assessment ID and workflow run identity;
- source repository and pinned source commit;
- product/profile identity and assessment configuration;
- collector, evaluator and schema versions;
- timestamps and execution provenance.

Every stage and retained artifact must refer to this same assessment context. A downstream stage must reject evidence from a different source commit or assessment.

### Stage 1 — Discovery and evidence collection

Run independent collectors against the same pinned source revision:

- Syft SBOM collection;
- Maven reactor/dependency graph collection;
- npm workspace/lockfile dependency graph collection;
- future ecosystem collectors, initially Python, Go and Rust.

Collectors remain ecosystem-specific. They must preserve each ecosystem's native resolution semantics and source evidence. They must not execute target project lifecycle scripts merely to discover dependency relationships unless a separately reviewed, isolated execution policy explicitly authorizes that behavior.

Each collector emits its native evidence and a normalized dependency graph conforming to `evidence/schemas/dependency-graph.schema.json`.

### Stage 2 — Canonical inventory and graph reconciliation

Build the canonical inventory from the SBOM and supported source/lockfile/graph observations.

The canonical inventory is the authoritative package population for vulnerability assessment. It owns stable assessment-scoped `package_id` values and canonical package identity, including PURL where resolvable.

Reconcile normalized graph nodes to canonical packages using exact, ecosystem-aware identity rules. Do not use package-name-only or fuzzy matching to manufacture associations.

Preserve:
- multiple installed versions of the same name;
- multiple module associations for one canonical package;
- direct and transitive edges;
- production, development, test, optional, peer, provided and build scopes when the collector can substantiate them;
- selected/resolved and omitted/unselected occurrences;
- source manifest and lockfile attribution;
- unresolved identities and graph-coverage gaps.

A package without a verified graph association remains in the canonical inventory and receives an explicit graph association status. Absence of an association is not proof that the package is absent from the application.

### Stage 3 — Vulnerability assessment against the canonical inventory

Stage 3 MUST consume the Stage 2 canonical inventory as its authoritative package population. It MUST NOT independently rediscover or substitute a raw SBOM package list.

For every canonical package, emit exactly one package-level OSV query outcome, including packages with missing/invalid identity or unsupported query identity. Preserve complete retrieved advisory documents.

For every package/advisory pair, evaluate the exact installed version with the evaluator registered for that ecosystem. Version assessment is separate from advisory matching and must preserve:
- original OSV affected ranges and explicit versions;
- evaluator name and version;
- comparison inputs and result;
- reason and evidence;
- unsupported or ambiguous range semantics as undetermined, never as not affected.

A query failure, unsupported ecosystem, unresolved identity, or undetermined range must not be converted into a clean result.

### Stage 4 — Impact and evidence analysis

Correlate vulnerability findings with normalized dependency graph evidence and canonical module associations.

Report separately:
- package/advisory match;
- version applicability;
- dependency presence and dependency scope;
- affected application module(s);
- root-to-package dependency path(s);
- code reachability, only when independent evidence supports a conclusion;
- remediation recommendation and remediation verification.

Dependency presence does not prove vulnerable-code reachability, execution, exploitability or business impact. Missing graph evidence must remain explicit and must not be interpreted as absence of dependency.

Impact analysis must be ecosystem-neutral at the normalized graph layer. Ecosystem-specific interpretation belongs in collectors and evaluators, not in the common impact traversal.

### Stage 5 — Dashboard and immutable evidence package

Persist canonical inventory, package query outcomes, package/advisory assessments, graph snapshots, impact evidence and dashboard records under the same assessment ID and source commit.

Produce a final evidence manifest containing each artifact's relative path, SHA-256 digest, byte size, schema version and producing stage/tool where applicable.

A final cross-stage validator must verify:
- assessment ID and source commit consistency;
- every canonical package has exactly one package-level query outcome;
- every advisory assessment references an existing canonical package;
- every graph association references a valid canonical package or is explicitly unresolved;
- module roots and graph edges reference valid graph nodes;
- ecosystem collection coverage and completeness are reported independently;
- dashboard ingestion and graph persistence have completed successfully;
- all required evidence files are present and match their manifest checksums.

Incomplete or inconsistent evidence must fail finalization or be explicitly marked partial according to a documented policy. It must never be presented as a complete successful assessment.

## Normalized dependency graph contract

The common graph contract is defined in `evidence/schemas/dependency-graph.schema.json`.

The contract is ecosystem-neutral and includes:

- assessment and source identity;
- collector identity/version and ecosystem;
- collection/completeness status and coverage counts;
- module/workspace roots;
- package nodes, including unresolved identities;
- directed dependency edges with relationship, scope and resolution status;
- source manifest/lockfile evidence;
- canonical package reconciliation status.

The schema is a transport and evidence contract. It does not prescribe how Maven, npm or another ecosystem resolves dependencies.

## Consequences

### Positive

- Maven behavior can be preserved while its output is adapted to a shared graph contract.
- npm and future collectors can be added without changing the canonical inventory or dashboard's fundamental graph model.
- Stage 3 has one unambiguous package population: the canonical inventory.
- Missing coverage and unsupported evaluation become measurable evidence states.
- Graph, vulnerability and dashboard evidence can be checked against one assessment identity.

### Costs and constraints

- Each ecosystem requires a tested collector and identity adapter.
- The schema and API ingestion contract need versioning and migration discipline.
- Scope and resolution semantics differ by ecosystem and must not be flattened into misleading equivalence.
- Full graph collection can be expensive; collectors should support deterministic fixtures and bounded integration tests before full repository runs.

## Migration plan

1. Add schema and fixture validation without changing the production workflow.
2. Adapt the existing Maven graph output to the normalized contract and prove parity against retained Maven graph fixtures.
3. Add npm lockfile/workspace collection and fixture-based tests.
4. Extend canonical reconciliation to associate graph nodes with canonical package IDs.
5. Add npm OSV version evaluation and tests for OSV range/event semantics.
6. Refactor impact traversal to consume the normalized graph, preserving existing Maven results.
7. Add Stage 5 cross-artifact validation and manifest completeness checks.
8. Extend dashboard coverage and evidence presentation.
9. Only then enable the new collectors in the full unified assessment workflow.

## Explicit non-goals

This decision does not authorize:
- automatic dependency upgrades or pull requests;
- automatic risk acceptance or remediation closure;
- treating dependency presence as code reachability;
- package-name-only graph reconciliation;
- executing arbitrary repository scripts during collection;
- changing the current production workflow before compatibility tests pass.


## Implementation status against this ADR — 2026-12-29

The ecosystem-neutral architecture remains the target; implementation is deliberately partial. Maven and npm package-lock v2/v3 graph collection are integrated, while Python, Go, Rust, Yarn and pnpm are discovery-only. Direct OSV assessment consumes canonical inventory; Maven impact is implemented and npm impact parity remains incomplete. The compatibility worker's current remediation implementation is Maven-focused and selected-module scoped. See `eosa-architecture.md` and `../STATUS.md` for the current matrix. This ADR records architectural invariants, not a claim that all ecosystems or stages are complete.