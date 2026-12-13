# Project Status

**As of:** 2026-12-13  
**Milestone:** First NiFi assessment workflow, evidence pipeline, and persistent Finding & Remediation Register prototype implemented in PR #21.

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

## Proposed in PR #20

- Deterministic finding identifiers and a separate customer-maintained triage ledger.
- Explicit triage states and allowed transitions.
- Append-only decision history with reviewer, rationale, timestamp and evidence references.
- Review-by date for accepted exceptions.
- JSON Schema validation contract and Markdown queue.
- Local CLI helper to record a decision without changing raw scanner observations.

## Current scanner toolchain

| Tool | Pinned version | Purpose |
|---|---:|---|
| Gitleaks | 8.30.1 | Secret-pattern detection |
| OSV-Scanner | 2.7.1 | Dependency vulnerability matching |
| Syft | 1.57.2 | CycloneDX SBOM generation |

The workflow verifies downloaded assets against checksum files published with those releases. This does not independently authenticate the checksum files.

## Current assessment interpretation

- OSV source-scan and SBOM-scan groups are scanner observations, not confirmed applicable vulnerabilities.
- Normalised findings are deduplicated package/advisory records, not confirmed exploitable vulnerabilities.
- Gitleaks detections are potential secret matches and require validation.
- SBOM output is a component inventory, not a security verdict.
- Package reconciliation is diagnostic; exact PURL differences are investigation leads, not proof of missing coverage.
- Applicability, reachability, remediation, and accepted-risk decisions are reviewer responsibilities.

## Not yet implemented or validated

- Cross-assessment triage ledger import and identity reconciliation.
- Reviewer authorisation and evidence-reference resolution.
- Secret finding validation and response workflow.
- Licence inventory and policy evaluation.
- SAST with an agreed ruleset and false-positive handling.
- Container image assessment.
- Build provenance and reproducible-build verification.
- Runtime and operational-readiness assessment.
- Evidence signing and customer-controlled long-term evidence storage.
- Production-grade isolated customer runners and independent security review.

## Next engineering priorities

1. Review Finding Triage v0.1 against representative OSV findings.
2. Investigate unknown package versions before applicability decisions.
3. Add secret finding validation and classification.
4. Add licence inventory and policy evaluation.
5. Validate the complete workflow against a pinned NiFi revision after scanner/toolchain changes.

## Prototype limitations

The workflow uses GitHub-hosted runners and seven-day artifact retention. It is intended for public-source prototyping, not confidential customer source or production credentials. Customer-controlled execution, isolation, evidence retention, signing and cross-run decision continuity remain necessary before enterprise deployment.
