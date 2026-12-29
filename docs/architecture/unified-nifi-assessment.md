# Unified NiFi assessment

**Workflow:** .github/workflows/eosa-unified-assessment.yml  
**Status:** Implemented assessment orchestration; impact analysis is a separate downstream capability.

## Execution model

1. Pin the requested NiFi ref to one immutable commit.
2. Run Syft SBOM collection, batched Maven reactor/transitive graph collection, and whole-repository ecosystem discovery against that commit.
3. Normalize the Maven graph and supported npm package-lock v2/v3 project graphs. Enrich the canonical inventory with npm workspace/module associations.
4. Build the canonical package inventory from SBOM and Maven graph observations; preserve source observations and graph reconciliation evidence.
5. Run one direct OSV assessment against the canonical inventory and verify exactly one package-level query outcome per canonical package.
6. Upload inventory and vulnerability assessment in bounded chunks; attach SBOM/OSV advisory evidence; persist Maven and normalized ecosystem graph snapshots; write an assessment manifest; upload one unified artifact.

## Ecosystem coverage

- Maven: batched reactor/transitive graph collection and normalized module graph.
- npm: whole-repository discovery and supported package-lock v2/v3 graph collection/normalization.
- Python, Go, Rust, Yarn and pnpm: discovered as project candidates, but graph resolution is not integrated yet.
- Version applicability currently has Maven and npm evaluators with conservative undetermined outcomes.
- Maven vulnerability-to-module impact analysis is a separate capability and is not invoked as a numbered job in this workflow. Equivalent npm impact analysis remains incomplete.

## Outputs

The unified artifact eosa-unified-nifi-assessment-<run-id> contains the assessment manifest, source SBOM evidence, Maven graph evidence, ecosystem discovery evidence, canonical inventory, normalized Maven/npm graphs where available, direct OSV query results, vulnerability assessment, and retained evidence document.

The workflow's Stage 4 is dashboard ingestion, graph persistence, manifest generation, and artifact publication. It does not currently run scripts/vulnerability_impact.py as part of the unified job graph.

## Safety and interpretation

- All collector branches use the same pinned source commit.
- Stage 3 consumes canonical inventory as its authoritative package population.
- A package query outcome of queried with no advisories is distinct from query failure, unresolved identity, or unsupported ecosystem.
- Advisory matching and version assessment do not establish applicability, code reachability, exploitability, or business impact.
- Selected dependency paths establish dependency presence only; omitted/conflicting occurrences remain evidence.
- A missing selected path is not an unaffected verdict.
- The workflow does not automatically upgrade dependencies, create remediation PRs, approve risk, or deploy.
- The workflow checks out source but does not execute target build scripts or application code.
- Dashboard ingestion uses authenticated API endpoints; GitHub Actions never connects directly to PostgreSQL.

See [Consolidated EOSA Architecture](eosa-architecture.md) and [Architecture Decision Register](decisions.md) for the full system context, diagrams, current-state matrix, and accepted decisions.


## Current implementation boundary — 2026-12-29

The unified assessment pipeline is the source of canonical inventory, direct OSV assessment and immutable graph evidence used by Remediation Intelligence. Compatibility validation is a separate workflow dispatched by the API to central GitHub Actions; it is not a stage in the unified assessment workflow. Maven and npm graph support remain asymmetric; Python, Go, Rust, Yarn and pnpm are discovery-only. Do not interpret a package in the canonical inventory as proof that a particular occurrence is selected/effective.