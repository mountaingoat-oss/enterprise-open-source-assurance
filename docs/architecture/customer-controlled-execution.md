# Customer-Controlled Execution Architecture

**Status:** Accepted as the initial architecture direction  
**Date:** 2026-12-13

## Context

Enterprise assurance requires access to source, dependency metadata, build outputs, and sometimes runtime configuration. Centralising those assets in a provider-operated service increases customer trust, data-handling, and attack-surface concerns.

The initial design therefore separates customer execution from provider-supplied assurance definitions and expertise.

## Trust zones

### Customer zone

The customer zone owns:
- source repositories and selected source revisions;
- CI/CD identity and credentials;
- assessment workers and scanner execution;
- build and test infrastructure;
- primary evidence storage;
- customer signing keys and final approval decisions.

In the first milestone, GitHub Actions is the execution environment. The workflow should use the minimum repository permissions and should not request production credentials.

### Provider zone (future)

A future provider service may host:
- versioned product assessment profiles;
- versioned policies and mappings;
- tool and vulnerability intelligence references;
- report templates and assurance guidance;
- customer-approved evidence ingestion and presentation.

This service is not part of the current implementation. It must not have remote arbitrary execution capability in customer environments.

## Data flow

1. A customer chooses a product profile and a source revision or release artefact.
2. Customer-controlled CI starts a bounded assessment.
3. Tools execute within the customer's environment.
4. Results are normalised into the evidence contract.
5. Evidence remains in customer storage by default.
6. The customer decides whether a summary, hashes, or detailed reports may be shared.

## Data-sharing modes

| Mode | Shared information | Default |
|---|---|---|
| Strict | Completion status and minimal metadata | Yes |
| Standard | Finding summaries, SBOM references, evidence hashes | No |
| Full | Detailed reports and approved artefacts | No |

No source code is transferred by default.

## Security requirements

- Treat source repositories, build scripts, package metadata, and generated artefacts as untrusted input.
- Prefer ephemeral, single-assessment workers. Do not run untrusted workflows on persistent shared self-hosted runners.
- Avoid privileged containers, broad host mounts, Docker socket access, and long-lived credentials.
- Use short-lived identity where external access is necessary.
- Restrict egress to explicitly required source, package, and advisory endpoints.
- Do not expose production networks, Kubernetes control planes, cloud metadata services, or production databases to assessment jobs.
- Record exact source identity, tool versions, policy version, execution time, and evidence hashes.
- Customer controls evidence retention and signing keys.

## Evidence integrity and limits

A manifest can bind evidence files to a source revision, run, toolchain, and policy version. Hashes detect subsequent changes. A customer-controlled signature can establish who signed the package and whether it changed after signing.

Neither a hash nor a signature proves that a scanner is correct, that coverage is complete, or that the assessed software is secure.

## Deployment evolution

1. **Initial:** CI integration in customer-owned GitHub Actions, GitLab CI, or Jenkins.
2. **Later:** customer Kubernetes deployment using isolated Jobs, dedicated service accounts, NetworkPolicies, and customer-owned object storage.
3. **High-assurance option:** customer-hosted or air-gapped bundle with signed releases and offline intelligence updates.

The initial implementation will not create cloud resources or operate a provider-side scanning cluster.

## Decision consequences

This design favours customer trust, limited data transfer, and simpler initial delivery. It also means customers must provide and maintain the execution environment, and the initial service cannot promise centralised visibility into all customer assessments.


## Prototype execution reality — 2026-12-29

Customer-controlled execution remains the product trust-boundary direction, but the current compatibility prototype uses central GitHub Actions and a GitHub-hosted runner. The API/dashboard and PostgreSQL are deployed on K3s; the API dispatches an opaque job ID and the hosted runner builds/runs the isolated worker container. This is not customer-hosted or air-gapped execution and must not be marketed as such. Customer-owned CI execution, private repository credentials, and customer-controlled evidence retention remain future deployment capabilities.