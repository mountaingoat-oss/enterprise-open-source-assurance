# Architecture documentation

Start here:

1. [Consolidated EOSA system architecture](eosa-architecture.md) — system context, assessment stages, data flows, deployment topology, implementation matrix, and known gaps.
2. [Architecture decision register](decisions.md) — accepted decisions, rationale/constraints, status, and PR #167 follow-up.
3. [ADR-0001: Multi-ecosystem assessment](adr-0001-multi-ecosystem-assessment-architecture.md) — canonical inventory, normalized graph contract, stage boundaries, and migration plan.

Component-level documents:

- [Unified NiFi assessment](unified-nifi-assessment.md)
- [Direct OSV and version assessment](direct-osv-version-assessment.md)
- [Vulnerability-to-module impact](vulnerability-module-impact.md)
- [Finding lifecycle](finding-lifecycle.md)
- [Persistent Finding & Remediation Register](finding-register.md)
- [Remediation Engine v1](remediation-engine-v1.md)
- [Compatibility validation](compatibility-validation-v1.md)
- [K3s compatibility workers](k3s-compatibility-workers.md)
- [Dashboard v2](dashboard-v2.md)
- [Customer-controlled execution](customer-controlled-execution.md)

When implementation changes, update the consolidated architecture and decision register in the same pull request as the material architecture change. Keep historical milestone documents, but label superseded behavior clearly.


## Current runtime migration

- [Compatibility validation contract](compatibility-validation-v1.md) — active GitHub Actions orchestration and worker evidence contract.
- [Kubernetes compatibility workers](k3s-compatibility-workers.md) — legacy K3s execution model, now rollback-only after PR #184.

PR #184 introduced central GitHub Actions orchestration; PRs #206–#207 established ordered worker-owned gates, preservation of partial terminal evidence, and separate result submission/reporting. This is the active compatibility execution baseline. Keep the legacy K3s page and manifests for rollback/reference only; do not use them as the active deployment guide. The normative execution order and evidence contract are in [Compatibility validation contract](compatibility-validation-v1.md), with the decision recorded as [D-028](decisions.md).


## Latest remediation architecture updates (2026-12-28)

The current remediation implementation is further specified by PRs #223–#229:

- Gate 2 separates upstream Maven version provenance from the selected consumer edit point.
- Gate 3 captures a pre-edit effective Maven reactor tree and compares it with the post-edit candidate tree; selected occurrence installed-version parity is mandatory.
- Maven build/test runs in root-reactor context for the selected application module and its prerequisites.
- Fresh OSV batch failures are isolated by recursive bisection, while any rejected component keeps reassessment inconclusive.
- Gate evidence uses responsive layouts and wraps long/nested values.

See [Compatibility validation](compatibility-validation-v1.md), [Consolidated EOSA system architecture](eosa-architecture.md), and [Architecture decision register](decisions.md). The current worker's selected-module execution boundary and remaining multi-module coverage gap are explicitly documented there.


## Authoritative current-state pointers (2026-12-29)

Use [`eosa-architecture.md`](eosa-architecture.md) for the active runtime topology and implementation boundaries, [`../STATUS.md`](../STATUS.md) for the chronological implementation ledger and current gaps, and [`decisions.md`](decisions.md) for D-033–D-037. The active compatibility path is central GitHub Actions with a hosted runner building the worker container; `k3s-compatibility-workers.md` is historical/rollback-only. Current `main` baseline: `8cafbefa16a0814899768df9c6ed173a77a552bb` (PR #235).
