# Project Status

**As of:** 2026-12-24  
**Baseline:** Repository main branch reviewed for the consolidated architecture documentation.

## Current product architecture

EOSA now has an integrated assessment and dashboard prototype:

- Unified NiFi GitHub Actions workflow pins one immutable source commit and fans out Syft SBOM generation, Maven dependency graph collection, and whole-repository ecosystem discovery.
- Canonical inventory reconciles SBOM and dependency observations into an assessment-scoped package population.
- Maven and supported npm package-lock v2/v3 projects produce normalized dependency graphs and module associations. Python, Go, Rust, Yarn, and pnpm are discovered but do not yet have integrated graph collectors.
- Direct OSV assessment queries every canonical package exactly once and records explicit query outcomes plus advisory-level installed-version assessments.
- Maven impact analysis maps findings to exact module-local selected dependency paths while preserving omitted/conflicting occurrences. npm module attribution exists; equivalent npm impact analysis remains incomplete.
- Authenticated chunked ingestion feeds the FastAPI dashboard/API. PostgreSQL stores assessment/finding data, graph snapshots, and the derived inventory/advisory read model.
- Finding disposition and remediation lifecycle are separate. Candidate version discovery is separate from compatibility validation.
- A K3s dispatcher creates disposable compatibility worker Jobs. The API does not execute application build scripts.
- API and worker container images are built/published separately.

See [Consolidated EOSA Architecture](architecture/eosa-architecture.md) and [Architecture Decision Register](architecture/decisions.md) for the complete architecture, diagrams, decision rationale, and implementation matrix.

## Key constraints and open work

1. Complete Maven transitive dependency ownership resolution across every canonical module association. PR #167 fixes empty Maven relativePath handling but does not solve the amqp-client ownership case across nifi-code-coverage and nifi-graph-processors.
2. Extend impact analysis and compatibility validation to npm and additional ecosystems.
3. Implement graph collectors for Python, Go, Rust, Yarn, and pnpm; until then discovery results are coverage evidence only.
4. Complete cross-stage evidence finalization checks and dashboard/read-model reconciliation.
5. Improve worker private-repository support, FQDN egress restrictions, interrupted-job lease recovery, and full SBOM artifact retention.
6. Maintain customer-controlled execution, evidence custody, and human approval as trust-boundary requirements.

## Operational reminders

- Use the existing PostgreSQL instance in namespace eosa-postgres and database eosa; do not create another PostgreSQL StatefulSet/PVC.
- GitHub Actions must call the authenticated EOSA API over HTTPS and must never connect directly to PostgreSQL.
- Inventory read-model backfill is a separate bounded operation. Preserve source assessment documents and reconcile read-model counts before processing additional assessments.
- Do not treat missing findings in a later assessment as closed or verified.
- Do not treat a candidate version, successful build, dependency graph change, or selected dependency path as proof of compatibility, applicability, reachability, or exploitability.
- Compatibility validation must cover all canonical module associations and fail closed when declaration ownership is ambiguous.
