# Remediation Engine v1 — Scope and Validation Contract

## In scope

1. Resolve a module-aware Maven dependency graph.
2. Correlate normalized OSV findings to exact resolved Maven coordinates.
3. Preserve all dependency paths from a NiFi module to a vulnerable transitive component.
4. Identify advisory-provided fixed versions without assuming that the highest version is compatible.
5. Produce a remediation proposal as a patch/branch, not an automatically merged change.
6. Compare baseline and candidate validation results.
7. Validate the resolved graph after the proposed change and retain machine-readable evidence.

## Dependency occurrence source of truth

Compatibility-job creation reuses the Dependency Graph Explorer module resolver and occurrence-path reconstruction. It captures every matching selected and omitted occurrence for each canonical module association, preserving occurrence index, scope, omission reason and root-to-package path evidence. The captured evidence is stored with the durable job so dispatcher polling does not reload graph snapshots. Normalized-graph reconstruction remains a compatibility fallback only for assessments without a persisted Graph Explorer snapshot. A present Graph Explorer snapshot with incomplete occurrence evidence fails closed rather than silently switching discovery sources.

## Validation sequence

- Record source commit, JDK, Maven version, settings/profile inputs and graph digest.
- Run baseline dependency resolution and selected baseline tests.
- Apply a proposed dependency change in an isolated worktree/branch.
- Resolve the candidate dependency graph.
- Verify that the exact vulnerable coordinate is absent from the relevant graph and that the intended fixed coordinate is present.
- Compile affected modules.
- Run selected unit tests, then relevant integration tests when configured.
- Compare candidate failures with baseline failures.
- Publish evidence and require human review before merge.

## Fail-closed rules

- A missing/invalid graph, module-resolution error, unknown coordinate mapping, or incomplete scan is not a pass.
- A passing test suite alone does not establish that a vulnerability is fixed.
- A graph change alone does not establish compatibility.
- No automated change is merged without human approval.
- Baseline failures must be recorded; candidate validation cannot claim a regression-free result if baseline evidence is missing.

## Deferred

Applicability/reachability analysis, SAST, exploitability scoring, container assessment, deployment policy, and runtime validation are deliberately deferred to later milestones.


## Current remediation contract — 2026-12-29

Remediation is advisory-driven, not a general upgrade bot. An upgrade candidate is not actionable merely because it is newer or appears in registry discovery. Eligibility requires affected installed-version evidence for the bound advisory, candidate not-affected evidence, a selected/effective dependency occurrence, proven editable declaration/property ownership and bounded collateral scope. Omitted/conflicting occurrences remain evidence and must not be treated as active dependency targets. Compatibility execution now runs through central GitHub Actions; the K3s dispatcher model is superseded. Maven validation remains selected-module scoped, with additional associated-module execution still a gap.