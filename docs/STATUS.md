# Project Status

**As of:** 2026-12-13  
**Milestone:** Repository foundation

## Implemented

- Product positioning, scope, non-goals, and engineering principles.
- Customer-controlled execution architecture and trust-zone boundaries.
- Initial Apache NiFi profile definition.
- Initial JSON Schema for the assessment evidence manifest.
- Manual GitHub Actions bootstrap workflow that validates a GitHub repository URL and resolves a selected ref to a commit.

## Not implemented

- Actual scanners or scan orchestration.
- Licence policy evaluation.
- Applicability triage and vulnerability finding normalisation.
- Report generation.
- Evidence hashing/signing automation.
- Runtime security checks.
- Provider control plane, portal, tenant management, or billing.
- Production-grade threat modelling and independent security review.

## Next engineering increments

1. Add automated tests for profile/schema validity and workflow input handling.
2. Select and pin the first scanner set; record versions and configurations.
3. Implement one end-to-end assessment path: source identity, secret scan, dependency inventory/advisory scan, SBOM, evidence hashes, manifest.
4. Add a report that distinguishes detected, applicable, remediated, retested, and accepted findings.
5. Validate the workflow against a deliberately selected NiFi tag or commit in an isolated environment.
6. Review permissions, runner isolation, outbound network access, retention, and evidence integrity before calling the workflow suitable for customer use.

## Acceptance criteria for the first vertical slice

- Assessment target resolves to an immutable commit.
- Tool versions and policy version are recorded.
- Scanner outputs are retained as evidence.
- Every evidence file has a SHA-256 digest in the manifest.
- The manifest validates against the committed schema.
- A concise report identifies scope, results, limitations, and unassessed areas.
- A clean run is not represented as proof that the software is secure or CVE-free.
