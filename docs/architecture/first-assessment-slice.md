# First NiFi Assessment Slice

**Status:** Initial implementation  
**Scope:** Manual assessment of a public GitHub source repository and selected ref.

## Checks

1. Gitleaks scans the selected Git history for exposed secrets. Reports use full redaction.
2. OSV-Scanner inspects recognised dependency manifests and lockfiles and matches packages against OSV advisories.
3. Syft generates a CycloneDX JSON SBOM from the checked-out source directory.
4. The evidence builder records source identity, tool versions, policy identifier, evidence SHA-256 digests, and a Markdown summary. It validates the manifest against the committed JSON Schema.

## Execution boundaries

- The target repository is checked out into a separate path.
- No target build, test, install, or application command is executed.
- The workflow uses read-only repository permissions and does not persist checkout credentials.
- Tool versions are pinned in the workflow; Linux x86-64 release assets are checked against each project’s published SHA-256 checksum file before installation. The workflow does not compile scanner tools from source.
- Evidence is uploaded as a seven-day Actions artifact for this prototype.

## Interpretation

Scanner output counts are not confirmed findings. OSV matches require dependency reachability and applicability review. Gitleaks matches require secret validation and response handling. An SBOM is an inventory, not a security verdict.

## Known gaps

- No licence-policy engine yet.
- No SAST engine yet.
- No build provenance or reproducible-build verification.
- No runtime assessment.
- No automated triage, remediation verification, exception workflow, signing, or customer evidence-store integration.
- The initial workflow uses a GitHub-hosted runner; customer-managed execution and isolated ephemeral workers require further design and validation.

## Operator instructions

Run **Actions → NiFi Assurance Assessment → Run workflow**. Supply a repository in `owner/name` form and a branch, tag, or commit. Download the `nifi-assessment-<run-id>` artifact to inspect the raw reports and manifest.

Do not run this prototype against private repositories or customer source until the authentication model, evidence handling, retention, and runner isolation have been reviewed.
