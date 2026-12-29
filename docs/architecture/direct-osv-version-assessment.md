# EOSA direct OSV and version-assessment target

## Required assessment contract

The canonical inventory remains the authoritative package set. Stage 3 must process every entry in `canonical_packages`; it must never filter packages out because PURL, version, or ecosystem metadata is missing. Each package receives exactly one query outcome:

- `queried`: OSV query completed, including a valid zero-advisory result.
- `query_failed`: OSV query or advisory retrieval failed after bounded retries.
- `identity_unresolved`: required package identity/version is missing or unusable.
- `not_supported`: reserved for an explicitly unsupported query identity after the ecosystem mapping is defined.

For each returned advisory, preserve the complete OSV advisory document and evaluate the exact installed version separately. Version outcomes are `affected`, `not_affected`, `not_listed_as_affected`, `range_undetermined`, `identity_unresolved`, and `query_failed`. The Maven evaluator is conservative: unknown version syntax, unsupported range types, or malformed boundaries must not become a not-affected conclusion.

OSV event semantics:
- `introduced`: inclusive lower boundary.
- `fixed`: exclusive upper boundary.
- `last_affected`: inclusive upper boundary.
- `limit`: exclusive upper boundary.

Version applicability is not code reachability. Keep reachability/exploitability as a separate dimension and leave it `not_assessed` unless independent evidence supports a conclusion.

## Pipeline sequence

1. Pin the source commit.
2. Generate Syft SBOM evidence.
3. Resolve Maven dependencies and preserve module-to-package associations and dependency edges.
4. Reconcile Syft and Maven observations into canonical packages without silently dropping unmatched observations.
5. Query OSV for every canonical package; retain per-package query status and complete advisory records.
6. Evaluate each package/advisory pair against the exact installed version; preserve source ranges, explicit affected versions, comparison evidence, reason, and evaluator version.
7. Keep reachability separate from version applicability.
8. Assemble immutable evidence and publish the assessment and graph to the dashboard.

## Transient service failures

PR #98 merged bounded retry handling for transient Maven Central 429/5xx/network failures in the Maven resolver. This PR carries the same principle into the OSV client: retry only HTTP 429, transient 5xx, and transport errors; honor Retry-After where supplied; cap attempts and backoff. Do not retry permanent 4xx responses or treat a failed query as a clean scan.

## Dependency graph distinction

The batched reactor transitive resolver output and the separately documented module-aware collector are not interchangeable by assumption. The workflow must validate which graph contract is consumed downstream and retain module-level ownership. A complete batch resolver artifact alone does not prove that the separately specified `dependency-graph.json` collector has run.

## Current implementation status (reviewed 2026-12-24)

The direct OSV assessment is integrated into the unified workflow's Stage 3. The workflow downloads the Stage 2 canonical inventory, runs scripts/direct_osv_assessment.py, verifies that each canonical package has exactly one query outcome, and uploads the resulting vulnerability assessment artifact.

The dashboard ingestion path consumes the canonical inventory and vulnerability assessment through bounded chunks. The dashboard inventory read model exposes package query outcomes, advisory identifiers, advisory retrieval status, and version-assessment summaries.

Remaining limitations and follow-up:
- The canonical inventory must remain the sole authoritative Stage 3 package population.
- Query failures, unresolved identities, unsupported ecosystems, and partial advisory retrieval must remain explicit and must never be represented as a clean result.
- Ecosystem-specific range semantics must be tested independently; unsupported/ambiguous semantics remain undetermined.
- Module impact and reachability remain separate from version assessment. Maven impact is implemented; equivalent npm impact remains incomplete.
- The dashboard relational read model is derived from retained source assessment documents and requires its separate migration/backfill/reconciliation process.
- Continue unit, integration, workflow, and dashboard contract validation as the evaluator and ingestion schema evolve.

For the current end-to-end architecture, see [Consolidated EOSA Architecture](eosa-architecture.md) and [Architecture Decision Register](decisions.md).


## Current-state clarification — 2026-12-29

Direct OSV assessment remains bound to the canonical inventory and exact installed package identity/version. It is upstream evidence consumed by Remediation Intelligence and compatibility Gate 1; it does not itself authorize a dependency edit. Candidate versions must be assessed against every bound advisory, and variant-specific OSV fixed events must not be generalized to another Maven classifier/variant without verifying package identity and registry publication. The latest observed compatibility run found one OSV advisory match for `com.google.guava:guava:33.7.1-jre`; that result was not a clean reassessment.