# Compatibility validation contract (v1)

## Trust boundary

EOSA's API never executes application build scripts. Customer-controlled workers perform dependency resolution, builds and tests in a disposable workspace. Workers must use least-privilege credentials, resource limits, restricted network access, and no production secrets.

## Lifecycle

1. An authenticated reviewer creates a job for an assessment package and candidate version.
2. EOSA binds the job to the assessment's immutable source commit.
3. A customer-controlled worker checks out that exact commit, applies the candidate in a disposable worktree, and runs ecosystem-specific checks.
4. The worker submits structured check evidence to the authenticated result endpoint.
5. EOSA validates the evidence contract and computes a conservative aggregate. It never auto-approves or sets a recommended version.

## API

- `POST /api/assessments/{assessment_id}/packages/{package_id}/compatibility`
  - Body: `{"candidate_version":"x.y.z"}`
  - Returns a durable job ID, source commit and `queued` status.
- `GET /api/compatibility/jobs/{job_id}`
  - Returns job state and recorded result.
- `POST /api/compatibility/jobs/{job_id}/results`
  - Body contains the exact candidate version, source commit and a `checks` object.

## Required checks

- `dependency_resolution`
- `dependency_conflicts`
- `build`
- `unit_tests`
- `security_reassessment`

Optional checks are `integration_tests` and `api_compatibility`. A missing required check yields `inconclusive`; a failed required check yields `failed`. Missing optional evidence yields `passed_with_warnings`. Only `passed` is eligible for a later recommendation decision. Even then, recommendation remains null pending human approval.

Each check has `status` (`passed`, `failed`, `not_run`, `not_configured`, or `inconclusive`), optional `summary`, and an `evidence` array of artifact references.

## Current implementation boundary

The k3s worker increment adds a dispatcher Deployment, one disposable Kubernetes Job per request, job-scoped worker authentication, Maven/npm candidate update and build/test execution, fresh Syft CycloneDX generation, batched OSV reassessment, evidence metadata submission, dashboard polling and job history. The worker is deliberately conservative: missing tests, dependency mediation, OSV query errors, unsupported workspaces, or incomplete evidence keep the result inconclusive or failed. Full SBOM file retention, private repository credentials, npm workspace-specific targeting, Maven transitive-only targeting, stale-lease recovery after abrupt node loss, and FQDN-based egress policy remain follow-up work. See [k3s compatibility workers](k3s-compatibility-workers.md) for deployment and security configuration.
