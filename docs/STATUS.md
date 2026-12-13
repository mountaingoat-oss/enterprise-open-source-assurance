# Project Status

**As of:** 2026-12-13  
**Milestone:** First NiFi assessment workflow and evidence pipeline implemented; assessment findings are ready for manual triage.

## Implemented

- Product positioning, scope, non-goals, and customer-controlled execution principles.
- Initial Apache NiFi assessment profile.
- Manual GitHub Actions assessment workflow using a separately checked-out target repository.
- Gitleaks secret-pattern detection with report redaction.
- OSV-Scanner source dependency scan and supplementary scan of the generated SBOM.
- Syft CycloneDX JSON SBOM generation.
- Package reconciliation diagnostics comparing Syft and OSV package identifiers.
- Vulnerability normalisation that deduplicates package/advisory observations across the two OSV scan paths while retaining scanner provenance.
- Evidence manifest generation with source identity, installed tool versions, timestamps, SHA-256 hashes, and JSON Schema validation.
- Markdown assessment summary, vulnerability report, and seven-day Actions artifact retention.
- Unit tests and pull-request CI validation.
- Renovate configuration for dependency update proposals; updates require review and validation.

## Current scanner toolchain

| Tool | Pinned version | Purpose |
|---|---:|---|
| Gitleaks | 8.30.1 | Secret-pattern detection |
| OSV-Scanner | 2.7.1 | Dependency vulnerability matching |
| Syft | 1.57.2 | CycloneDX SBOM generation |

The workflow downloads Linux x86-64 release assets and checks them against checksum files published with those releases. This verifies downloaded assets against the published checksums, but does not independently authenticate the checksum files. The evidence manifest records versions reported by the installed executables.

## Current assessment interpretation

- OSV source-scan and SBOM-scan groups are scanner observations, not confirmed applicable vulnerabilities.
- Normalised findings are deduplicated package/advisory records, not a count of confirmed exploitable vulnerabilities.
- Gitleaks detections are potential secret matches and require validation; they are not automatically confirmed exposed credentials.
- SBOM output is a component inventory, not a security verdict.
- Package reconciliation is diagnostic. Exact PURL differences are investigation leads, not proof of missing coverage.
- Applicability, reachability, remediation, and accepted-risk decisions are not automated.

## Not yet implemented or validated

- Manual or automated vulnerability applicability and reachability triage.
- Secret finding validation, classification, and response workflow.
- Remediation tracking and post-fix verification.
- Licence inventory and policy evaluation.
- SAST with an agreed ruleset and false-positive handling.
- Container image assessment.
- Build provenance and reproducible-build verification.
- Runtime and operational-readiness assessment.
- Evidence signing and customer-controlled long-term evidence storage.
- Production-grade isolated customer runners and independent security review.

## Next engineering priorities

1. Validate and classify the current vulnerability and secret observations.
2. Improve package/version identity handling where OSV reports unknown package versions.
3. Add explicit finding lifecycle states and evidence-backed triage decisions.
4. Add licence inventory and policy evaluation.
5. Validate the complete workflow against a pinned NiFi release or commit after scanner/toolchain changes.

## Prototype limitations

The current workflow uses GitHub-hosted runners and seven-day artifact retention. It is intended for public-source prototyping, not confidential customer source or production credentials. Customer-controlled execution, isolation, evidence retention, and signing remain necessary before enterprise deployment.
