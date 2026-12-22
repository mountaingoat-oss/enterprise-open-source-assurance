# Multi-ecosystem unified assessment architecture

**Status:** Target architecture proposed by ADR-0001. This document describes the intended architecture; the current workflow is not yet fully migrated.

## Stage model

| Stage | Responsibility | Authoritative input | Principal outputs |
|---|---|---|---|
| 0 — Source identity and assessment context | Pin repository revision and assessment configuration | User/workflow dispatch | Immutable assessment context |
| 1 — Discovery and evidence collection | Run Syft and ecosystem-specific dependency graph collectors | Pinned source commit | SBOM and normalized graphs |
| 2 — Canonical inventory and graph reconciliation | Create canonical package population and correlate graph nodes | SBOM, native graph evidence | Canonical inventory, module associations, graph coverage |
| 3 — Vulnerability assessment against canonical inventory | Query OSV and assess exact installed versions | Stage 2 canonical inventory | One query outcome per canonical package and advisory-level version assessments |
| 4 — Impact and evidence analysis | Correlate findings with modules and dependency paths; keep reachability separate | Stage 2 graph plus Stage 3 findings | Module impact, dependency paths, evidence and explicit unknowns |
| 5 — Dashboard and immutable evidence package | Persist data and validate all stage contracts | Outputs from Stages 0–4 | Dashboard records, evidence manifest and final validation |

## Current implementation versus target

The current unified workflow already follows the key Stage 3 dependency: Stage 3 downloads and assesses the Stage 2 canonical inventory. The workflow currently runs Syft and the batched Maven graph collector in parallel, then reconciles those inputs before direct OSV assessment.

The target expands Stage 1 graph collection beyond Maven and makes graph normalization/reconciliation ecosystem-neutral. It also expands version evaluation and impact analysis beyond Maven. Those capabilities must be implemented and validated before the workflow is described as multi-ecosystem end-to-end.

| Capability | Current baseline | Target |
|---|---|---|
| SBOM discovery | Syft | Syft plus future ecosystem-specific discovery where justified |
| Dependency graph | Maven | Maven, npm, then Python/Go/Rust |
| Canonical package inventory | Multi-ecosystem identities | Same authoritative package population, reconciled with all graph collectors |
| Vulnerability query | Direct OSV against canonical inventory | Same contract |
| Version assessment | Maven evaluator | Ecosystem-specific evaluators behind a common result contract |
| Module impact | Maven-specific assumptions | Normalized ecosystem-neutral graph traversal |
| Final evidence validation | Stage-level checks and manifest | Cross-stage identity, referential integrity, completeness and checksum validation |

## Dependency graph contract

All ecosystem collectors emit `evidence/schemas/dependency-graph.schema.json`. Native collector artifacts remain available as source evidence. The normalized graph records module/workspace roots, package nodes, directed edges, dependency scope, resolution status, source files and canonical inventory reconciliation.

A normalized graph is not a replacement for native lockfiles or resolver output. It is the shared representation used by downstream EOSA stages.

## Stage 3 invariant

Stage 3 MUST consume only the Stage 2 canonical inventory as its authoritative package population. It must produce exactly one package-level OSV query outcome per canonical package. Every package/advisory version assessment refers to the canonical package ID and the exact installed version in that inventory.

Missing or unsupported identity is an explicit outcome. It must not cause a package to be dropped. Unsupported version semantics remain undetermined, not unaffected.

## Evidence interpretation

- Advisory match is not the same as affected-version determination.
- Affected-version determination is not code reachability.
- Dependency presence is not proof of execution or exploitability.
- No graph association is not proof of absence from the application.
- A fixed version reported by an advisory is not automatically a compatible remediation recommendation.

## Implementation sequence

1. Validate this schema with positive and negative fixtures.
2. Adapt the existing Maven graph into the normalized contract and prove parity.
3. Add npm workspace/lockfile graph collection.
4. Reconcile normalized nodes to canonical package IDs using exact ecosystem-aware identity.
5. Add npm version applicability tests and implementation.
6. Refactor impact traversal to use the normalized graph.
7. Add final Stage 5 cross-artifact validation.
8. Enable new collectors in the full workflow only after targeted integration tests pass.

See [ADR-0001](adr-0001-multi-ecosystem-assessment-architecture.md) for the decision record and migration constraints.
