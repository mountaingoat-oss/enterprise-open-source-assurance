# Unified NiFi assessment: agreed execution and evidence contract

## Execution model

The unified assessment pins one immutable NiFi source commit. Stage 1A, 1B, and 1C all consume that exact commit. Stages 1B and 1C are independent collectors; neither consumes the other's output. Stage 2 waits for all three Stage 1 outputs and reconciles their evidence. No downstream stage runs when a required collector is incomplete.

## Stages

1. **Stage 0 — Source pinning.** Resolve the requested ref to one commit SHA. Every checkout and artifact is tied to that SHA.
2. **Stage 1A — Syft SBOM.** Produce a CycloneDX SBOM and retain the source SHA and Syft version.
3. **Stage 1B — Complete reactor transitive graph.** Run the occurrence-preserving batched resolver across the complete Maven reactor. Retain the manifest, all batch outputs, consolidated nodes/edges, scopes, occurrences, omissions, provenance, and completeness/integrity summary.
4. **Stage 1C — Module-aware graph.** Independently collect the Maven dependency tree for every discovered reactor module. Retain each raw DOT file and a consolidated JSON representation with each module's own nodes and edges. A module failure makes the collector incomplete. This collector must use Maven 3.10.2 or newer for the selected NiFi revision.
5. **Stage 2 — Canonical inventory.** Reconcile Syft and Maven observations into one canonical package identity per ecosystem/namespace/name/version. Preserve source observations, ambiguous/unmatched observations, module associations, and evidence provenance. Do not silently drop packages. Retain both Maven graph artifacts as evidence; do not collapse their distinct collection semantics.
6. **Stage 3A — Direct OSV queries.** Query every canonical package. Every package receives exactly one explicit outcome: queried, query_failed, identity_unresolved, or not_supported. Preserve advisory retrieval completeness and partial failures.
7. **Stage 3B — Version applicability.** Evaluate the exact installed version against the advisory's affected records. Preserve original advisory records, version/range evidence, evaluator version, and conservative undetermined outcomes.
8. **Stage 3C — Reachability.** Keep code/runtime reachability distinct from version applicability. Mark it not_assessed unless separate evidence supports an assessment.
9. **Stage 4 — Evidence and persistence.** Assemble the full reproducible evidence bundle, validate identities, completeness, coverage, and payload size, then submit inventory/findings and persist graph evidence using the existing dashboard API contract. Do not depend on the parked chunked inventory endpoints.

## Stage 1B versus Stage 1C

- **1B** is the complete reactor-wide, occurrence-preserving transitive-resolution evidence set.
- **1C** is independently collected per-module dependency-tree evidence, including module-local nodes and edges.
- The two outputs overlap intentionally. Stage 2 deduplicates package identity, not evidence. A package observed in several modules remains one canonical package with several module associations.
- The collectors must use the same pinned source commit. Their module coverage must be reconciled before Stage 2.

## Stage 1C output contract

The artifact contains `dependency-graph.json`, `collection-progress.json`, and one raw DOT file per module. Each `module_results[]` record includes the module coordinate, POM, DOT filename, node/edge counts, parsed nodes with a `coordinate`, and parsed edges with `from`, `to`, and an occurrence index. The raw DOT files remain authoritative source evidence. The parsed sets are a normalized view; they must not be represented as preserving duplicate DOT occurrences unless the parser is changed to retain them explicitly.

## Failure and acceptance rules

- No silent partial success. Failed modules, batches, package queries, and advisory retrievals are explicitly counted and retained.
- A graph marked incomplete cannot pass the Stage 1 gate.
- Stage 1B and 1C must use the same source commit and reconcile module coverage.
- Every canonical package must have one OSV query outcome.
- Version applicability is not reachability, exploitability, or proof of runtime use.
- Dashboard success is established only by a successful response from the deployed ingestion endpoint and confirmation that the assessment is persisted.
- The first full NiFi run is an integration test, not proof supplied by unit tests alone.
