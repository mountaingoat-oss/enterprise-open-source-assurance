# Package Inventory Reconciliation

The first assessment slice compares three package inventories:

1. Syft components with Package URLs (PURLs) from the generated CycloneDX SBOM.
2. OSV-Scanner package extraction from recognised source manifests and lockfiles.
3. OSV-Scanner package extraction from the generated CycloneDX SBOM.

## Matching rule

The initial implementation uses exact PURL string equality. It does not infer equivalence between aliases, case variants, missing versions, or package-manager-specific naming conventions. This is intentional: semantic matching requires ecosystem-aware rules and tests.

## Outputs

Every assessment generates:

- `package-reconciliation.json`: complete unique-PURL difference sets, per-ecosystem counts, OSV source-record counts, duplicate-record counts, and source-file attribution.
- `package-reconciliation.md`: concise summary and interpretation limits.

Both files are included in the evidence manifest and hashed alongside the raw scanner outputs.

## Interpretation

- OSV source records can repeat the same PURL in multiple POM files. Record counts must not be presented as unique dependency counts.
- Source-only PURLs may arise from project/module manifests, test or provided scopes, unresolved versions, or graph/resolution differences.
- SBOM-only PURLs may arise from Syft's file and package cataloguing, generated/test fixtures, or differences in source manifest interpretation.
- Exact PURL differences are investigation leads, not proof of missing coverage.
- An exact match between Syft and OSV SBOM extraction proves that OSV accepted the PURLs in that SBOM. It does not prove that Syft discovered every dependency present in the project.

## Next analytical work

1. Classify unmatched PURLs by ecosystem and version completeness.
2. Separate production/runtime, test, provided, optional, and build-only dependency scopes where evidence supports it.
3. Inspect parent/child Maven POM relationships and duplicate source-file appearances.
4. Add ecosystem-aware canonicalisation only with fixture-based tests and documented rules.
5. Keep unresolved differences visible; do not collapse them into a single coverage percentage.


## Current downstream contract — 2026-12-29

Inventory reconciliation now feeds the canonical package population used by direct OSV assessment and dashboard inventory views. Exact PURL identity and source provenance remain important; do not infer effective Maven resolution from inventory membership. A canonical package may have multiple module associations and selected/omitted occurrences. Effective dependency state must be established from graph occurrence and Maven resolution evidence, not by selecting the largest-looking version or interpreting a conflict annotation alone.