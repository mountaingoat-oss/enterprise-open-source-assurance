# Project Status

**As of:** 2026-12-13  
**Milestone:** First NiFi assessment vertical slice implemented; awaiting CI execution.

## Implemented

- Product positioning, scope, non-goals, and engineering principles.
- Customer-controlled execution architecture and trust-zone boundaries.
- Initial Apache NiFi assessment profile.
- Manual GitHub Actions assessment workflow.
- Gitleaks secret detection, OSV-Scanner dependency matching, and Syft CycloneDX SBOM generation.
- Evidence manifest generation with SHA-256 hashes and validation against the committed JSON Schema.
- Markdown assessment summary and seven-day evidence artifact retention.
- Unit tests and a pull-request validation workflow.

## Not yet verified

The workflow and tool installation have been committed on a feature branch, but the full GitHub Actions assessment has not yet completed successfully. Toolchain installation, scanner invocation against NiFi, actual output formats, and end-to-end artifact generation remain to be verified by a GitHub Actions run.

## Not implemented

- SAST engine and security rule policy.
- Licence-policy evaluation.
- Applicability/reachability triage and finding normalisation.
- Build provenance or reproducible-build verification.
- Runtime security checks.
- Evidence signing and customer-controlled long-term storage.
- Provider control plane, portal, tenant management, or billing.
- Production-grade threat modelling and independent security review.

## Next engineering increments

1. Run the workflow against a pinned NiFi release tag or commit and debug any toolchain or output-format issues.
2. Confirm scanner coverage and document unsupported dependency formats.
3. Add licence inventory and policy evaluation as a separate, reviewable stage.
4. Add SAST with explicit rules and false-positive handling.
5. Add finding lifecycle states: detected, triaged, applicable, not applicable, remediated, retested, accepted exception.
6. Review runner isolation, network egress, evidence retention, and signing before any customer use.

## Acceptance criteria for this milestone

- Assessment target resolves to an immutable commit.
- Tool versions and policy version are recorded.
- Scanner outputs are retained as evidence.
- Every raw evidence file is SHA-256 hashed in the manifest.
- The manifest validates against the committed schema.
- A concise report identifies scope, results, and limitations.
- A clean run is not represented as proof that software is secure or CVE-free.
