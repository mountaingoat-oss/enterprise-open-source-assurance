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

## Current PR implementation boundary

This PR adds a direct OSV query client with bounded retry behavior, explicit per-package outcomes, and the Maven applicability evaluator/tests carried forward from the previous evaluator draft. The remaining workflow integration and dashboard ingestion changes must be completed and validated before this PR is mergeable. In particular:
- wire direct query output into the unified workflow and replace the OSV-Scanner-only Stage 3 path;
- ensure matcher output includes a version assessment for every package/advisory pair;
- preserve packages with unresolved identity and report them explicitly;
- validate complete graph evidence and resolve whether the module-aware collector remains required;
- update dashboard payload/ingestion to carry the expanded assessment contract, using the API's actual deployed schema;
- verify ingestion against the dashboard before adopting chunked inventory upload; PR #96 remains independent and is not assumed merged;
- run unit, integration, workflow, and dashboard contract tests.

This is intentionally a draft; the added Python components are not yet called by `.github/workflows/eosa-unified-assessment.yml`.
