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
