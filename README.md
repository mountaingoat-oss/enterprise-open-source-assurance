# Enterprise Open-Source Assurance

**Adopt Open Source with Enterprise Confidence.**

A customer-controlled assurance framework for evaluating open-source technologies across security, software composition, licensing, build integrity, operational readiness, and verifiable evidence.

## What this is

Enterprise Open-Source Assurance (EOSA) helps an enterprise answer five adoption questions:

1. Is the project and release suitable for the intended use?
2. What security risks and known vulnerabilities apply to the selected source or artefact?
3. Are component and dependency licences compatible with enterprise policy?
4. Can the product be built, deployed, operated, and maintained responsibly?
5. Is there a reproducible evidence package supporting the adoption decision?

EOSA orchestrates established tools and adds the assurance profile, policy interpretation, evidence model, and engineering review around their results. It is not intended to replace specialist scanners.

## Operating principle: customer-controlled execution

Assessment runs in the customer's environment. Source code, build credentials, production credentials, and primary evidence remain under customer control. The prototype in this repository runs in GitHub Actions; a production customer deployment must move execution and evidence retention into the customer's own CI environment.

The provider does not need source-code access or unrestricted access to customer infrastructure. Any future evidence exchange must be explicit, authenticated, minimal, and customer-approved.

## First vertical slice: Apache NiFi

The first profile targets Apache NiFi as an external source repository. The assessment workflow is manually triggered and performs:

- **Gitleaks:** secret detection across the selected Git history, with report redaction enabled.
- **OSV-Scanner:** dependency vulnerability matching against OSV data for supported manifests and lockfiles.
- **Syft:** CycloneDX JSON SBOM generation from the checked-out source tree.
- **Package reconciliation:** diagnostic comparison of package identifiers from Syft and both OSV scan paths.
- **Vulnerability normalisation:** deduplicated package/advisory observations across the two OSV scan paths, retaining scanner provenance and available advisory metadata.
- **Finding triage:** deterministic finding IDs and an initial reviewer queue.\n- **Finding & remediation register:** a customer-owned cross-assessment register that preserves observations, decisions, remediation progress, and evidence references.
- **Evidence builder:** immutable source identity, actual installed tool versions, timestamps, SHA-256 digests, schema validation, and a Markdown summary.

The workflow does not run NiFi build scripts, tests, package-manager install hooks, or application code. It does not modify the target repository.

### Run the assessment

1. Open **Actions → NiFi Assurance Assessment**.
2. Select **Run workflow**.
3. Enter a public GitHub repository as `owner/name` (default: `apache/nifi`).
4. Enter a branch, tag, or commit (default: `main`).
5. Download the `nifi-assessment-<run-id>` artifact after completion. It contains the raw scanner outputs, CycloneDX SBOM, package reconciliation reports, normalised vulnerability findings, initial finding triage ledger, manifest, and Markdown assessment reports.

The workflow uses GitHub-hosted runners for this prototype and retains evidence artifacts for seven days. Do not use it for private or customer source until the authentication, isolation, retention, and data-handling model has been reviewed.

## Triage a finding locally

The generated `finding-triage.json` is an initial queue; it does not assert applicability. For cross-assessment continuity, use the separate customer-owned Finding & Remediation Register. It ingests each run's `vulnerability-findings.json` while preserving prior decisions and remediation history. After downloading the artifact, use the helper from the EOSA repository root:

```bash
python scripts/finding_triage.py \
  --ledger /path/to/finding-triage.json \
  --finding-id EOSA-<20-hex-characters> \
  --state applicable \
  --rationale "Affected version and execution path confirmed by review." \
  --reviewer "reviewer@example.com" \
  --evidence "review/evidence-reference.md"
```

Accepted exceptions require `--review-by YYYY-MM-DD`. The helper appends a decision event and updates the adjacent Markdown snapshot. See [Finding Lifecycle and Triage](docs/architecture/finding-lifecycle.md) and [Persistent Finding & Remediation Register](docs/architecture/finding-register.md) for the register workflow. Keep the register in customer-controlled storage; do not commit customer findings to this public repository.

## Scanner version management

The workflow uses exact, pinned stable versions rather than floating latest tags. Current pins are Gitleaks 8.30.1, OSV-Scanner 2.7.1, and Syft 1.57.2. It downloads the Linux x86-64 release assets and verifies each archive/binary against the checksum file published with that release before installation. The evidence manifest records versions reported by the installed executables, not just the intended pins.

Tool upgrades should be reviewed deliberately, regression-tested, and validated with a full assessment before being treated as production-approved.

## How to interpret results

Scanner counts are raw observations, not confirmed vulnerabilities or policy violations. Normalised OSV findings are deduplicated package/advisory observations across two scan paths; they are not necessarily confirmed applicable or exploitable vulnerabilities. OSV matches require applicability and reachability triage. Gitleaks matches require secret validation and appropriate handling. Package reconciliation is diagnostic: exact PURL differences do not prove missing coverage. A generated SBOM is an inventory, not a security verdict.

An OSV result indicating that no supported packages were detected is a coverage gap, not a clean dependency scan. A successful scan does not prove that the product is secure or CVE-free.

## Non-goals for the initial milestone

- A generic vulnerability scanner.
- A SaaS control plane or multi-tenant dashboard.
- A Kubernetes operator or managed scanning cluster.
- A claim that automated scans prove software is secure or CVE-free.
- Automatic modification of customer or upstream source code.
- Production penetration testing or active runtime probing without explicit scope and authorisation.

## Architecture documentation

Start with the [EOSA system and technology architecture](docs/architecture/system-overview.md) and the [architecture documentation index](docs/architecture/README.md). Architecture pages embed rendered Mermaid diagrams and document implemented behavior, trust boundaries, and known limitations. The [project context](project-context.md) records durable decisions and must be updated alongside material architecture changes.

## Repository layout

```text
.
├── .github/workflows/       # Assessment and framework CI
├── docs/architecture/       # Trust model and assessment design
├── evidence/schemas/        # Machine-readable evidence contracts
├── product-profiles/nifi/   # NiFi-specific assessment scope
├── scripts/                 # Evidence generation and validation
└── tests/                   # Framework tests
```

## Principles

- **Customer ownership:** the customer controls source, execution environment, credentials, evidence, and signing keys.
- **Least privilege:** jobs receive only the permissions they require.
- **Reproducibility:** record source revision, tool versions, policy version, scope, and timestamps.
- **Transparency:** disclose scanner limitations, unassessed areas, and exceptions.
- **Evidence integrity:** hash evidence and support customer-side signing; a signature proves integrity and origin, not the correctness of a finding.
- **No false assurance:** distinguish detected findings from confirmed applicability and verified remediation.

## Current limitations

The first vertical slice does not yet include SAST, licence policy enforcement, build provenance, runtime assessment, automated applicability analysis, remediation execution, exception approvals, or evidence signing. The workflow is a prototype, not a production-ready enterprise service.

## Security

Do not submit production credentials, proprietary source code, customer artefacts, or confidential findings to this repository. Use a customer-controlled private assessment environment for customer-specific evidence. Report suspected vulnerabilities in this project privately to the repository owner.

## Licence

No licence has been selected yet. Until a licence is added, do not assume that this repository grants permission to reuse, modify, or redistribute its contents.


## Web dashboard (private prototype)

The dashboard supports local SQLite development and a private Render + Neon deployment with Google OIDC email allowlisting. See [Render + Neon deployment instructions](docs/deployment/render-neon.md) and [Dashboard architecture](docs/architecture/dashboard-v1.md). Do not use this single-tenant prototype for confidential customer findings until security review, role separation, backup/restore validation and operational controls are complete.


## Architecture and engineering decisions

The current architecture and durable project decisions are maintained in:

- [Consolidated EOSA system architecture](docs/architecture/eosa-architecture.md) — end-to-end system, assessment stages, data flows, deployment diagrams, implementation status and known gaps.
- [Architecture decision register](docs/architecture/decisions.md) — major decisions, constraints and follow-up requirements.
- [Architecture documentation index](docs/architecture/README.md) — component design references and ADRs.

These documents distinguish implemented behavior from partial implementation and future direction. Update them alongside material architecture changes.


## Compatibility validation execution

Compatibility validation is dispatched by the EOSA API to the central GitHub Actions workflow `.github/workflows/compatibility-validation.yml` using a GitHub App. A GitHub-hosted runner builds and executes the isolated worker container. The worker performs ordered advisory, ownership/collateral, graph-integrity, build/test and fresh security-reassessment checks, then writes terminal `result.json`. A separate Actions step submits that result to EOSA; subsequent steps publish evidence and enforce the conservative decision. The API remains the job-control, evidence-validation and persistence plane and does not execute application build scripts. The former K3s dispatcher/Job path is inactive and rollback-only. A green workflow or accepted result submission is not a remediation pass; missing evidence remains inconclusive and human approval is required. See [compatibility validation architecture](docs/architecture/compatibility-validation-v1.md) and [decision register D-028](docs/architecture/decisions.md).


## Current implementation baseline — 2026-12-29

The repository's current architecture baseline is the consolidated system design in [`docs/architecture/eosa-architecture.md`](docs/architecture/eosa-architecture.md), the chronological implementation record in [`docs/STATUS.md`](docs/STATUS.md), and the accepted decisions in [`docs/architecture/decisions.md`](docs/architecture/decisions.md). The current `main` baseline reviewed for this documentation update is `8cafbefa16a0814899768df9c6ed173a77a552bb` (PR #235).

Compatibility validation is orchestrated by the EOSA API through the central GitHub Actions workflow. A GitHub-hosted runner builds `dashboard/worker.Dockerfile` and executes the isolated worker; the API is the durable job/evidence control plane and does not execute application builds. The former K3s dispatcher is inactive and rollback-only. The worker now has a Java 21 JDK toolchain (PR #235), and Maven reactor build/test execution has been corrected (PR #228). A real validation run has demonstrated dependency resolution, conflict checks, Maven build and unit-test execution, followed by a security reassessment that found an OSV advisory; this is not a remediation pass.

Do not interpret a declared package version or an omitted dependency occurrence as the effective resolved version. Compatibility assessment is for an eligible, selected/effective occurrence and must be grounded in immutable graph and advisory evidence. Omitted/conflicting occurrences remain remediation and collateral-impact evidence; they are not independently actionable upgrade targets merely because they appear in inventory.

Older component pages are retained as historical design records where appropriate. Their current/superseded status is stated explicitly; use the consolidated architecture and status ledger for the authoritative present-day view.
