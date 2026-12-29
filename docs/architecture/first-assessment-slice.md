# First NiFi Assessment Slice

**Status:** Implemented prototype  
**Scope:** Manual assessment of a public GitHub source repository and selected ref.

## Assessment stages

1. **Target identity:** Validate the repository/ref inputs, check out the selected source into a separate directory, and record the resolved commit SHA.
2. **Secret detection:** Gitleaks scans the selected Git history with report redaction enabled.
3. **Source dependency scan:** OSV-Scanner inspects supported manifests and lockfiles and records package vulnerability observations.
4. **SBOM generation:** Syft generates a CycloneDX JSON inventory from the checked-out source tree.
5. **SBOM vulnerability scan:** OSV-Scanner scans the generated SBOM as a supplementary, independent input path.
6. **Package reconciliation:** EOSA compares package identifiers from Syft and both OSV scan paths. This is diagnostic evidence; exact PURL differences do not by themselves prove missing coverage.
7. **Vulnerability normalisation:** EOSA deduplicates OSV observations by ecosystem, package name, package version, and advisory identity while retaining scanner provenance, source paths, aliases, severity information, and fixed-version events when available.
8. **Evidence generation:** The evidence builder records source identity, actual tool versions, policy identifier, timestamps, evidence SHA-256 digests, validates the manifest against the committed JSON Schema, and produces a Markdown assessment summary.

## Execution boundaries

- The target repository is checked out separately from the EOSA framework.
- No target build, test, install, package-manager hook, or application command is executed.
- The workflow uses read-only repository permissions and does not persist checkout credentials.
- Gitleaks, OSV-Scanner, and Syft versions are pinned in the workflow.
- Linux x86-64 release assets are checked against the checksum files published by each project. This does not independently authenticate those checksum files.
- Evidence is uploaded as a seven-day GitHub Actions artifact for this prototype.

## Evidence outputs

The assessment artifact includes raw scanner outputs, the CycloneDX SBOM, package reconciliation JSON/Markdown, normalised vulnerability findings JSON/Markdown, tool/version and source identity records, the evidence manifest, and the assessment summary.

## Interpretation

- OSV vulnerability groups and normalised findings are scanner observations, not confirmed applicable or exploitable vulnerabilities.
- A normalised record represents a package/advisory observation after cross-scan deduplication; it is not necessarily a unique underlying vulnerability across every package/version context.
- Gitleaks matches require validation and response handling; they are not automatically confirmed exposed credentials.
- An SBOM is an inventory, not a security verdict.
- Package reconciliation is diagnostic. Differences in PURL qualifiers or package discovery methods require investigation rather than automatic conclusions.
- No applicability, reachability, remediation, or accepted-risk decisions are made automatically.

## Known gaps

- No automated vulnerability applicability or reachability triage.
- No secret finding validation/classification workflow.
- No remediation verification or exception management.
- No licence-policy engine.
- No SAST engine.
- No build provenance or reproducible-build verification.
- No runtime assessment.
- No evidence signing or customer-controlled evidence-store integration.
- The initial workflow uses a GitHub-hosted runner; customer-managed execution and isolated ephemeral workers require further design and validation.

## Operator instructions

Run **Actions → NiFi Assurance Assessment → Run workflow**. Supply a repository in `owner/name` form and a branch, tag, or commit. Download the `nifi-assessment-<run-id>` artifact to inspect the raw reports and manifest.

Do not run this prototype against private repositories or customer source until the authentication model, evidence handling, runner isolation, and retention model have been reviewed.


## Historical milestone status — 2026-12-29

This page documents the initial NiFi assessment slice and is retained as a historical milestone. Its limitations have since been partly addressed by the unified assessment workflow, canonical inventory, direct OSV assessment, graph persistence, dashboard and remediation intelligence. It is not the complete current product specification. Use `unified-nifi-assessment.md`, `eosa-architecture.md`, and `../STATUS.md` for current behavior and remaining gaps.