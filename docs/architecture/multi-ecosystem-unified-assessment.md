# Multi-ecosystem unified assessment architecture

**Status:** Partially implemented. The current implementation and target expansion are distinguished below.

## Assessment stages

| Stage | Responsibility | Current implementation |
|---|---|---|
| 0 — Source identity | Pin repository revision and assessment configuration | Implemented in unified workflow |
| 1A — SBOM | Collect CycloneDX inventory | Syft implemented |
| 1B — Maven graph | Resolve reactor/transitive dependencies | Batched Maven resolver implemented |
| 1C — Ecosystem discovery | Discover project roots across entire repository | Implemented for Maven, npm, Yarn, pnpm, Python, Go, Rust |
| 1C/2 — npm graph | Resolve supported lockfiles and normalize workspace graph | npm package-lock v2/v3 implemented |
| 2 — Canonical inventory | Reconcile source observations and graph associations | Implemented; npm association enrichment integrated |
| 3 — Vulnerability assessment | Query OSV and assess exact installed versions | Direct OSV integrated; Maven/npm evaluator coverage |
| Separate impact capability | Map findings to module dependency paths | Maven implemented; npm equivalent incomplete |
| Workflow Stage 4 — Persistence | Ingest inventory/findings/evidence and persist graph snapshots | Implemented through authenticated chunked API |
| Platform lifecycle | Finding disposition and remediation tracking | Implemented prototype |
| Compatibility validation | Validate candidate changes in isolated workers | Implemented prototype; multi-module Maven ownership remains incomplete |

## Normalized dependency graph contract

All ecosystem graph collectors target evidence/schemas/dependency-graph.schema.json. Native collector artifacts remain source evidence. The normalized graph records assessment/source identity, collector and ecosystem, module/workspace roots, package nodes, directed edges, dependency scope, resolution status, source evidence, and canonical package reconciliation.

The schema is a transport/evidence contract. It does not prescribe how Maven, npm, or another ecosystem resolves dependencies. Ecosystem-specific collectors preserve native semantics.

## Canonical inventory invariant

Stage 3 MUST consume Stage 2 canonical inventory as its authoritative package population. It must produce exactly one package-level OSV query outcome per canonical package. Every advisory version assessment refers to the canonical package ID and exact installed version.

Missing identity, unsupported ecosystem, failed query, partial advisory retrieval, and undetermined range semantics remain explicit. They are never clean results.

## Current gaps

- Python, Go, Rust, Yarn, and pnpm have discovery markers but no integrated graph resolvers.
- npm module associations are present, but equivalent npm vulnerability-to-module impact and remediation validation are not complete.
- Maven impact is a separate capability; it is not a numbered job in the current unified workflow.
- Cross-stage finalization must continue to validate source identity, package/query coverage, graph references, completeness, dashboard persistence, and manifest integrity.

See [ADR-0001](adr-0001-multi-ecosystem-assessment-architecture.md), [Consolidated EOSA Architecture](eosa-architecture.md), and [Architecture Decision Register](decisions.md).


## Current implementation correction — 2026-12-29

Maven and supported npm package-lock v2/v3 graph collection are integrated at the documented levels. Python, Go, Rust, Yarn and pnpm are repository-discovery evidence only; do not describe them as graph-resolved ecosystems. Maven module impact is implemented; npm impact/compatibility parity remains incomplete. Compatibility worker execution is currently Maven selected-module scoped, not complete cross-ecosystem remediation. See `eosa-architecture.md` and `../STATUS.md` for the authoritative matrix.