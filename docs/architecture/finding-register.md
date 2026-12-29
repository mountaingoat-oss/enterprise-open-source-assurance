# Persistent Finding and Remediation Register

## Purpose

The register is the customer-owned system of record across assessment runs. Individual assessment artifacts remain immutable snapshots of what a particular run observed. The register links those snapshots over time while retaining reviewer decisions and remediation history.

## Data model

Each persistent finding has four separate concerns:

- **Identity:** ecosystem, package name, exact package version and primary advisory ID.
- **Observations:** assessment ID, source commit, timestamp, severity, scanner provenance, source paths, PURL, aliases and fixed-version metadata.
- **Disposition:** reviewer-controlled applicability/risk decision.
- **Remediation:** progress toward a fix and verification.

Scanner source, source file path, severity, and aliases are deliberately excluded from the finding ID because they can change between scanner versions or assessment runs. The current ID algorithm uses the primary advisory ID; a change in canonical advisory selection can still create a new identity and requires future alias-aware migration.

## Separate state dimensions

### Disposition

- `needs_review`
- `applicable`
- `not_applicable`
- `accepted_exception`

### Remediation progress

- `not_started`
- `planned`
- `in_progress`
- `fixed`
- `retest_pending`
- `verified`
- `reopened`

A finding can remain `applicable` while remediation is in progress. A code change marked `fixed` is not considered verified until retest evidence is recorded.

## Cross-assessment behaviour

Run the register CLI against each downloaded assessment's `vulnerability-findings.json`:

```bash
python scripts/finding_register.py ingest \
  --register customer-evidence/nifi-register.json \
  --findings path/to/vulnerability-findings.json \
  --assessment-id 49133526597 \
  --source-commit 828033ca94c732f65aed84cd20359e972e6fa644
```

The command appends observations to existing records and preserves decision and remediation histories. Re-ingesting the same assessment ID is rejected to prevent duplicate history.

A finding not present in the latest assessment receives `latest_observation_status=not_observed_in_latest_assessment`. It is not closed, remediated, or deleted. Investigate whether the package disappeared, scanner coverage changed, or the dependency inventory differs.

### Package-version correlation

Finding IDs include the exact package version, so an upgrade can create a new finding ID. Ingestion correlates records with the same ecosystem, package name and primary advisory ID but different versions. The records remain separate and receive reciprocal `version_correlations` entries marked `review_required=true`. This is an investigation link, not proof that the upgrade fixed the advisory. Changes in canonical advisory IDs are not automatically correlated.

### Retest and verification

When a reviewer has moved a finding to `retest_pending` and a later assessment does not observe it, ingestion adds a `verification_candidates` entry. The state remains `retest_pending`; EOSA does not automatically mark it verified. A reviewer must inspect scan scope and supporting test evidence, then explicitly record `verified`. If a finding previously marked `verified` reappears, ingestion changes it to `reopened` and appends an assessment-linked event.

## Record a disposition decision

```bash
python scripts/finding_register.py decide \
  --register customer-evidence/nifi-register.json \
  --finding-id EOSA-<20-hex-characters> \
  --disposition applicable \
  --rationale "Affected package version confirmed in the assessed dependency tree." \
  --reviewer "reviewer@example.com" \
  --evidence customer-evidence/reviews/CVE-review.md
```

Accepted exceptions additionally require `--review-by YYYY-MM-DD`.

## Record remediation progress

```bash
python scripts/finding_register.py remediate \
  --register customer-evidence/nifi-register.json \
  --finding-id EOSA-<20-hex-characters> \
  --status in_progress \
  --rationale "Dependency upgrade is being implemented." \
  --owner "engineering-team" \
  --evidence "pull-request/123"
```

To verify a fix, record the sequence `fixed` → `retest_pending` → `verified`, each with its own evidence reference. The register does not itself execute builds or tests.

## Render a report

```bash
python scripts/finding_register.py report --register customer-evidence/nifi-register.json
```

This writes an adjacent Markdown snapshot.

## Ownership and security

The register can contain sensitive vulnerability and remediation information. Keep it in customer-controlled storage with access controls and backups. Do not commit customer registers to this public repository or upload them to the public EOSA assessment workflow.

This prototype uses a local JSON file. It does not provide concurrent-write locking, authenticated reviewer identities, role-based approvals, evidence-reference resolution, cryptographic event signing, or tamper-proof storage. Use a controlled single-writer workflow and protect the register with customer-managed storage and versioned backups. A database-backed service is a later deployment option, not a requirement for the prototype.


## Current platform relationship — 2026-12-29

This JSON register CLI is a historical/customer-controlled workflow and is not the persistence implementation for the active K3s dashboard. The current dashboard/API stores assessment, inventory, advisory, graph and remediation evidence in PostgreSQL. Preserve the semantic invariants documented here: absence from a later assessment does not close a finding; disposition and remediation are separate; version correlation is not proof of a fix; only explicit retest evidence can verify remediation. See `eosa-architecture.md` for the active data plane.