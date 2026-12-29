# Finding Lifecycle and Triage

## Purpose

The vulnerability normaliser records what OSV-Scanner reported. It does not determine whether vulnerable code is present, reachable, exploitable, or acceptable. This lifecycle adds a separate reviewer-controlled decision record without changing scanner observations.

## States

| State | Meaning |
|---|---|
| `needs_review` | Initial state. Scanner observation only; applicability is unknown. |
| `applicable` | A reviewer has evidence that the advisory applies to the identified package/version in the assessed context. |
| `not_applicable` | A reviewer has documented why the advisory does not apply in the assessed context. |
| `remediated` | A corrective change has been made; this is not proof that the fix works. |
| `retested` | Post-change evidence supports that the issue is no longer present for the tested scope. |
| `accepted_exception` | An authorised risk exception is recorded with rationale, evidence and a review-by date. |

The state machine deliberately separates applicability from remediation. An exception is not a remediation. A retest is not inferred from a version number alone.

## Allowed transitions

- `needs_review` → `applicable` or `not_applicable`
- `applicable` → `remediated` or `accepted_exception`
- `not_applicable` → `needs_review` when new evidence requires reassessment
- `remediated` → `retested` or back to `applicable` if retest fails
- `retested` → `applicable` if a later assessment reopens the issue, or `accepted_exception`
- `accepted_exception` → `needs_review` or `applicable` when the exception is revisited

All decisions require a non-empty rationale, reviewer identity, timezone-aware timestamp and at least one evidence reference. Accepted exceptions additionally require a `review_by` date.

## Evidence ledger

The assessment builder creates `finding-triage.json` and `finding-triage.md`. Every normalised finding receives a deterministic `EOSA-` identifier derived from package/advisory identity. Initial records have `applicability=unknown`, `triage_status=needs_review` and an empty decision history.

The JSON ledger is the working record. The Markdown file is a readable snapshot. A decision appends an event; previous events are not overwritten.

## Record a decision locally

After downloading and extracting the assessment artifact, keep the JSON ledger and run the helper from the EOSA repository root:

```bash
python scripts/finding_triage.py \
  --ledger /path/to/finding-triage.json \
  --finding-id EOSA-<20-hex-characters> \
  --state applicable \
  --rationale "Affected version and execution path confirmed by review." \
  --reviewer "reviewer@example.com" \
  --evidence "review/evidence-reference.md"
```

For an accepted exception, add `--review-by YYYY-MM-DD`. Repeat `--evidence` for multiple references. The command updates the JSON ledger and its adjacent Markdown snapshot.

## Important operating constraint

Each new assessment run generates a fresh initial queue from that run's findings. The prototype does not yet import or reconcile an earlier customer-maintained ledger into a later assessment. Preserve prior ledgers as evidence; do not assume a fresh queue carries forward earlier decisions. Cross-run finding identity, reviewer authorisation, evidence-reference validation and durable customer-controlled storage are future work.

## Non-goals

This module does not automatically determine exploitability, reachability, severity policy, risk acceptance authority, or whether a remediation is sufficient. It does not alter OSV scanner output or claim that a package is safe.


## Current platform relationship — 2026-12-29

This document describes the earlier local finding-triage ledger and its state model. The current platform also has assessment-scoped PostgreSQL read models and a separate disposition/remediation lifecycle in the dashboard. Do not conflate scanner observations, advisory version applicability, reviewer disposition, remediation progress, compatibility validation, and verified remediation. Compatibility worker evidence is an input to human review; it does not automatically transition a finding to remediated or verified.