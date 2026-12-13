# Project Status

**As of:** 2026-12-13  
**Milestone:** First NiFi assessment completed; moving scanner installation from source compilation to checksum-verified release binaries.

## Implemented

- Product positioning, scope, non-goals, and engineering principles.
- Customer-controlled execution architecture and trust-zone boundaries.
- Initial Apache NiFi assessment profile.
- Manual GitHub Actions assessment workflow.
- Gitleaks secret detection, OSV-Scanner dependency matching, and Syft CycloneDX SBOM generation.
- Evidence manifest generation with SHA-256 hashes and JSON Schema validation.
- Markdown assessment summary and seven-day evidence artifact retention.
- Unit tests and pull-request CI validation.

## Scanner toolchain policy

Use exact, approved stable versions rather than floating latest tags. Record the actual installed versions in every assessment manifest. Upgrade versions deliberately, run framework regression tests, and verify the full scanner workflow against a pinned target revision before promoting a toolchain update.

Current candidate versions:
- Gitleaks 8.30.1
- OSV-Scanner 2.7.1
- Syft 1.57.2
- GitHub-hosted Ubuntu Linux x86-64 release binaries

These versions are pinned in the workflow. The workflow downloads release assets and verifies them against the projects’ published checksum files before installing. The evidence builder records actual installed versions. This reduces repeated Go compilation but does not independently authenticate the checksum files; stronger provenance verification remains future work.

## Not yet verified

- End-to-end assessment with the upgraded scanner versions.
- Scanner coverage across all NiFi dependency manifests and lockfiles.
- Finding normalisation, applicability/reachability triage, and remediation verification.
- Licence-policy evaluation, SAST, build provenance, and runtime assessment.
- Evidence signing and customer-controlled long-term storage.
- Production-grade runner isolation and independent security review.

## Next engineering increments

1. Confirm framework CI passes with checksum-verified binary installation.
2. Execute the updated workflow against a pinned NiFi release or commit.
3. Confirm manifest versions match the binaries actually executed.
4. Compare results with the previous assessment while accounting for changed tool versions and target commit.
5. Investigate dependency coverage and normalise scanner findings.
6. Add licence inventory and policy evaluation.
7. Add SAST with explicit rules and false-positive handling.
