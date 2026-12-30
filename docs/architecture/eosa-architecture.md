# EOSA — consolidated system architecture

**Status:** Current-state architecture reconciled against main on 2026-12-27  
**Repository:** mountaingoat-oss/enterprise-open-source-assurance  
**Normative companion:** [Architecture decision register](decisions.md)

> This document describes repository-implemented behavior and distinguishes it from target capabilities. It supersedes older overview text where that text describes only the original Gitleaks/OSV-Scanner/Syft prototype.

## 1. Product boundary

Enterprise Open-Source Assurance (EOSA) is an evidence-driven assurance and remediation platform for enterprise adoption and operation of open-source software. It combines source/dependency inventory, advisory intelligence, dependency context, impact analysis, reviewer disposition, remediation candidate discovery, isolated compatibility validation, and dashboard/evidence history.

There are two execution domains:

- **Assessment pipeline:** GitHub Actions orchestrates collection and analysis of a pinned source revision. The unified NiFi workflow is the current end-to-end assessment entry point.
- **Platform/remediation plane:** FastAPI serves the dashboard and ingestion/read APIs; PostgreSQL persists assessments and finding state. For compatibility validation, the API dispatches the central GitHub Actions workflow through a GitHub App. A GitHub-hosted runner builds and executes the isolated worker container, then submits terminal evidence to the API. The K3s dispatcher/Job model is inactive and rollback-only.

The customer-controlled execution principle remains the security direction: customer source, credentials, build/test execution, evidence retention, and approval decisions should remain in customer-controlled infrastructure. The current prototype has a private K3s dashboard/API and an allowlisted public-source worker. A provider control plane, customer-installed package, and air-gapped execution are future directions, not current product capabilities.

## 2. System context

~~~mermaid
flowchart LR
  SRC["Source repository"] -->|"pinned commit"| CI["GitHub Actions orchestration"]
  CI --> COL["Syft + Maven + ecosystem discovery"]
  COL --> INV["Canonical inventory + normalized graphs"]
  INV --> OSV["Direct OSV + version assessment"]
  OSV --> ING["Authenticated chunked ingestion"]
  ING --> API["FastAPI API + dashboard"]
  API <--> DB[("PostgreSQL")]
  API -->|"GitHub App workflow_dispatch"| GH["Central GitHub Actions"]
  GH --> RUNNER["GitHub-hosted runner"]
  RUNNER --> WORKER["Resource-limited worker container"]
  WORKER --> RESULT["Terminal result.json"]
  RESULT -->|"separate authenticated submit step"| API
  API --> UI["Authenticated dashboard workspaces"]
~~~

**Trust boundaries:** source and generated evidence are untrusted; collection runs separately from the API; API validates evidence and does not execute customer build scripts; compatibility workers execute in a resource-limited container on a GitHub-hosted runner; database access is server-side; reviewers retain approval authority. GitHub Actions calls HTTPS APIs and never connects directly to PostgreSQL.

## 3. Assessment lifecycle

### Stage 0 — immutable assessment identity

The workflow pins the requested NiFi ref to an immutable commit before launching collectors. The assessment ID is the GitHub Actions run ID. Repository, commit, product, workflow identity, tool/collector versions, timestamps, and schema versions bind downstream evidence. All stage artifacts must refer to the same assessment and source commit.

### Stage 1 — independent evidence collection

The current workflow fans out into three jobs:

- **1A — Syft SBOM:** CycloneDX JSON inventory from the pinned source tree.
- **1B — Maven graph:** batched Maven reactor/transitive resolver. Module-level selected and omitted occurrences are retained.
- **1C — repository-wide ecosystem discovery:** filesystem-only scan of the entire source repository for Maven, npm, Yarn, pnpm, Python, Go, and Rust project markers. Discovery is not dependency resolution.

Current integrated graph collectors are Maven and npm. The npm path consumes supported package-lock v2/v3 inputs, derives workspace graphs without installing dependencies, normalizes/merges them, and enriches canonical module associations. Python, Go, Rust, Yarn, and pnpm are discovery-only/unsupported for graph resolution today. Unsupported lockfile formats are surfaced rather than represented as resolved graphs.

~~~mermaid
flowchart TB
  PIN["Stage 0: pin source commit + assessment ID"]
  PIN --> SYFT["1A: Syft CycloneDX SBOM"]
  PIN --> MAVEN["1B: Maven reactor/transitive graph"]
  PIN --> DISC["1C: whole-repository ecosystem discovery"]
  DISC --> NPM["npm package-lock graph normalization"]
  SYFT --> INV["Stage 2: canonical inventory"]
  MAVEN --> INV
  NPM --> INV
  INV --> OSV["Stage 3: direct OSV per canonical package"]
  INV --> GR["Normalized Maven/npm graph evidence"]
  OSV --> DASH["Dashboard + retained evidence"]
  GR --> DASH
~~~

### Stage 2 — canonical inventory and graph reconciliation

scripts/canonical_inventory.py builds the assessment-scoped package population from Syft and Maven observations. It retains raw observations and reconciliation status, preserves distinct installed versions and identity metadata, and creates stable assessment-scoped package IDs. Maven identities are represented as ecosystem-aware PURLs, including relevant type/classifier qualifiers.

Maven and npm graph evidence is normalized to evidence/schemas/dependency-graph.schema.json. The shared graph represents modules/workspaces, roots, package nodes, directed edges, dependency scopes, resolution status, source evidence, and canonical package reconciliation. Ecosystem-specific resolvers retain native package-manager semantics.

The npm enrichment step adds module associations to the canonical inventory. One canonical package may have multiple module associations. Unresolved graph-to-inventory mappings remain explicit.

**Authority rule:** canonical inventory is the authoritative package population for vulnerability assessment. Graphs add module/path context; they do not replace the package inventory. Exact ecosystem-aware identity is required; package-name-only or fuzzy matching must not manufacture associations.

### Stage 3 — direct OSV and version assessment

scripts/direct_osv_assessment.py queries OSV using the canonical inventory and enforces exactly one package-level query outcome per canonical package. Outcomes include queried, query_failed, identity_unresolved, and not_supported. A successful zero-advisory result is distinct from failure or missing identity.

For every package/advisory pair, EOSA preserves advisory affected-range/version evidence and evaluates the exact installed version through an ecosystem evaluator. Current evaluator coverage includes Maven and npm, with conservative undetermined behavior. Unsupported range syntax or ambiguous comparisons remain undetermined rather than unaffected.

Advisory matching, version assessment, applicability, reachability, and exploitability are separate dimensions. A package may have multiple advisory matches. A match is not proof of applicability, execution, reachability, or exploitability.

### Impact analysis — separate downstream capability (not a numbered job in the current unified workflow)

Maven impact analysis uses the reactor transitive graph and exact Maven coordinate/version matching to map findings to module-local selected dependency paths. Selected paths establish dependency presence only. Omitted/conflicting occurrences remain evidence and are excluded from selected-path traversal. A no-match result is not an unaffected verdict.

The canonical inventory's module associations define remediation scope. The NiFi amqp-client case has two module associations: nifi-code-coverage and nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors, with different selected/omitted path evidence. Compatibility validation must evaluate every association, preserve conflict/omission context, and not stop at one selected path.

The normalized graph contract is intended to support ecosystem-neutral impact traversal. Current impact implementation is Maven-oriented. npm graph collection and associations exist, but equivalent npm vulnerability-to-module impact and compatibility validation are incomplete until implemented and tested.

**Workflow boundary:** the current .github/workflows/eosa-unified-assessment.yml does not invoke scripts/vulnerability_impact.py as a numbered assessment job. The workflow's Stage 4 performs bounded inventory/vulnerability ingestion, attaches retained SBOM/OSV evidence, persists Maven and normalized ecosystem graphs, writes the assessment manifest, and uploads the unified artifact. Impact analysis is a separately runnable capability and should not be represented as a completed step in the current end-to-end workflow.

### Workflow Stage 4 — dashboard ingestion, graph persistence, and read models

The workflow uploads canonical inventory and vulnerability assessment in bounded chunks to the EOSA API using HTTPS and a bearer ingestion token. SBOM/advisory evidence and graph snapshots use separate ingestion contracts/endpoints. API validation checks assessment identity, source commit, payload shape, and graph schema/completeness. Graph snapshots are stored separately from finding-register state.

dashboard/app.py is the FastAPI application. It serves static dashboard workspaces and authenticated APIs. SQLite is supported for local development; PostgreSQL is used in K3s. Google OIDC email allowlisting protects browser access; machine ingestion uses a dedicated bearer token. Same-origin protection applies to browser writes, with explicit exceptions for authenticated machine ingestion and internal compatibility routes.

dashboard/inventory_read_model.py provides relational package/advisory read paths. The PostgreSQL read model has package, module-association, observation, finding, query-outcome, and metadata tables. It is populated from retained assessment documents by a separate bounded backfill process. Backfill must preserve source assessment documents and reconcile row counts before processing additional assessments.

### Dependency-path read-model rebuild — current operating model

The dependency-path read model is derived from the assessment's canonical inventory associations and normalized graph snapshots. The API endpoint `POST /api/graphs/normalized/ingest/backfill` returns HTTP 410; a long-running rebuild must not be initiated through that synchronous HTTP endpoint.

For now, operators can run `deploy/k3s/eosa-dependency-path-backfill-job.yaml` for one assessment using a validated API image. The Job runs the canonical CLI/rebuild implementation in a separate pod, uses the existing PostgreSQL secret, processes one assessment in one transaction, and is manually re-created for each assessment by deleting the prior Job with the stable name. There is no automatic Job controller or API-to-Kubernetes dispatch for dependency-path rebuilds.

**Important implementation boundary:** the current application still invokes `rebuild_dependency_path_read_model` from inventory and normalized-graph finalization. Those synchronous calls have not yet been removed. The manual Job is therefore an available operator-controlled rebuild path; it does not yet make all normal ingestion finalization asynchronous. Moving all rebuilds to Jobs requires a separate code change covering durable/idempotent scheduling and detection that all expected graph inputs for an assessment have arrived.

The observed rebuild for assessment `51313050530` processed 2,835 packages, 181,449 associations, 84,276 occurrences and 67,171 descendants in about 18 minutes 17 seconds. Descendant expansion accounted for about 82% of computation time. This is one observed NiFi assessment, not a universal performance guarantee. See [the Job runbook](../DEPENDENCY_PATH_BACKFILL.md) and the 2026-12-30 entry in [project status](../STATUS.md).

### Finding disposition and remediation lifecycle — platform domain workflow

Scanner/OSV observations are separate from reviewer disposition and remediation progress.

- Disposition: needs_review, applicable, not_applicable, accepted_exception.
- Remediation: not_started, planned, in_progress, fixed, retest_pending, verified, reopened.
- A finding absent from a later assessment is not automatically closed.
- A fix is not verified until retest evidence is recorded.
- A previously verified finding that reappears can be reopened.
- Version changes create separate version-specific identities with review-required correlation; records are not silently merged.

The Finding & Remediation Register is the persistent domain record. Reviewer identity, rationale, timestamps, evidence references, and exception review dates are required. It contains sensitive customer evidence.

### Candidate discovery and compatibility validation — platform domain workflow

Candidate discovery and compatibility validation are distinct:

1. **Candidate discovery:** scripts/remediation/version_intelligence.py consults Maven Central/npm registry metadata and advisory fixed-version events. Output is candidate evidence, not a compatibility verdict.
2. **Job creation:** API creates a durable job bound to assessment, canonical package, candidate version, source repository, and immutable source commit.
3. **Dispatch:** API dispatches `.github/workflows/compatibility-validation.yml` through a GitHub App using only the opaque job ID. The workflow-start callback retrieves immutable persisted context and a short-lived job-scoped result token.
4. **Execution:** GitHub-hosted runner builds and runs the isolated worker container. The worker executes advisory eligibility, ownership/collateral preflight, candidate edit and graph integrity, dependency resolution/conflict analysis, builds/tests, and fresh SBOM/security reassessment in order. It writes terminal `result.json`; it does not submit directly to the API.
5. **Submission and aggregation:** a separate Actions step submits the terminal JSON to the API. Actions then publishes the authoritative summary/artifact and enforces the final decision. API acceptance means evidence was received, not that remediation passed. Missing required evidence is inconclusive; a failed required check fails the candidate. A fully passed required-check set is eligible for human review only; no automatic merge or approval occurs.

Required checks: advisory_eligibility, ownership, execution_integrity, dependency_resolution, dependency_conflicts, build, unit_tests, security_reassessment. Optional checks may be recorded separately, but cannot compensate for missing required evidence.

**Maven ownership rules:** edits must be derived from the selected module's own POM and its locally resolvable parent chain. For an empty <relativePath/>, retain the selected module POM and stop local parent traversal. Never fabricate or edit an external parent. If a dependency declaration is absent from the module/parent chain, treat it as a transitive ownership problem and fail closed rather than applying an unscoped version override.

PR #167 implements the empty-relativePath parent-chain correction. It does not solve ownership of the transitive amqp-client dependency across both module associations. The next implementation must resolve actual editable owner(s) for every associated path, validate every affected module, and remain inconclusive if ownership cannot be proven.

### Evidence and audit — cross-cutting capability

Current workflow artifacts have 90-day GitHub Actions retention. Evidence includes source commit, assessment ID, tool/collector metadata, canonical inventory, normalized graphs, OSV query outcomes, advisory/version assessments, and ingestion references. Evidence manifests and schemas exist. The target final validator checks identity consistency, package/query coverage, graph references, module coverage, completeness, dashboard persistence, and artifact digests before marking an assessment complete.

## 4. Deployment architecture

~~~mermaid
flowchart TB
  subgraph K3S["K3s cluster"]
    subgraph A["eosa-api namespace"]
      API["eosa-api Deployment: FastAPI + UI"]
      SVC["ClusterIP Service"]
    end
    subgraph D["eosa-postgres namespace"]
      PG["Existing PostgreSQL StatefulSet"]
      PVC[("Existing 10Gi local-path PVC")]
      PG --- PVC
    end
    subgraph W["eosa-workers namespace"]
      DISP["Compatibility dispatcher"]
      RBAC["Namespaced Job RBAC"]
      JOB["Ephemeral validation Jobs"]
      NP["Worker NetworkPolicy"]
      DISP --> JOB
      DISP --- RBAC
      JOB --- NP
    end
    SVC --> API
    API --> PG
    API --> DISP
    JOB -->|"job-scoped result token"| API
  end
  GH["GitHub Actions"] -->|"HTTPS + ingestion token"| SVC
  USER["Authorised reviewer"] -->|"Google OIDC / HTTPS"| SVC
  JOB --> EXT["Allowlisted public GitHub, registries, OSV"]
~~~

Repository deployment facts:

- API namespace eosa-api; Deployment eosa-api; ClusterIP Service.
- PostgreSQL is an existing instance in eosa-postgres; do not create another StatefulSet/PVC. Database: eosa.
- Worker namespace eosa-workers; dispatcher has namespaced Job create/get/list/delete permissions.
- Worker Jobs run non-root, drop capabilities, disable privilege escalation, have no service-account token, use resource/deadline limits, and are TTL-cleaned.
- Worker repositories are explicitly allowlisted and public-only; private source checkout is not implemented.
- API and worker have separate Dockerfiles and publish workflows. They are distinct runtime artifacts.
- GitHub Actions calls API endpoints; it never connects directly to PostgreSQL.
- API Service is ClusterIP-only in the checked-in manifest. HTTPS ingress/tunnel and OAuth redirect configuration are deployment prerequisites.
- PostgreSQL local-path storage is node-local; off-node backup and restore validation are required. Do not delete/recreate the existing PVC.

## 5. Architecture invariants

1. One immutable source commit and assessment ID bind all evidence.
2. Canonical inventory is the sole authoritative package population for Stage 3.
3. Every canonical package has exactly one query outcome, including unresolved/unsupported/failure.
4. Ecosystem collectors/evaluators preserve native semantics.
5. Exact ecosystem-aware identity is required for graph reconciliation.
6. One package can map to multiple modules and paths; preserve all associations.
7. Selected and omitted occurrences are both retained; selected-path traversal excludes omitted edges.
8. Advisory match, version applicability, module dependency presence, code reachability, exploitability, disposition, remediation, and verification are distinct.
9. Candidate discovery is not compatibility proof.
10. Compatibility covers every canonical module association and fails closed when edit ownership is uncertain.
11. API processes evidence and orchestrates jobs; isolated workers execute builds/tests.
12. No automatic risk acceptance, dependency PR merge, or remediation closure.
13. Assessment documents are immutable source evidence; read models are derived/backfilled separately.
14. Customer control of source, execution, credentials, evidence, signing, and approval is the long-term trust model.

## 6. Implementation status

| Capability | Evidence | State |
|---|---|---|
| Unified NiFi assessment | .github/workflows/eosa-unified-assessment.yml | Implemented |
| Syft CycloneDX SBOM | Stage 1A | Implemented |
| Maven reactor graph | Maven resolver workflow/scripts | Implemented |
| Whole-repository ecosystem discovery | scripts/discover_ecosystem_projects.py | Implemented |
| npm package-lock graph | scripts/normalize_npm_dependency_graph.py | Implemented for supported formats |
| Python/Go/Rust/Yarn/pnpm graph resolution | Discovery only | Not implemented |
| Canonical inventory | scripts/canonical_inventory.py | Implemented |
| Direct OSV per canonical package | scripts/direct_osv_assessment.py | Implemented |
| Maven/npm version assessment | scripts/vulnerability_applicability.py | Implemented with limitations |
| Maven module impact | scripts/vulnerability_impact.py | Implemented; dependency-presence evidence |
| npm module associations | scripts/enrich_canonical_inventory_npm.py | Implemented |
| npm equivalent impact engine | No equivalent integrated engine | Incomplete |
| Dashboard/API | dashboard/app.py and dashboard/static | Implemented prototype |
| PostgreSQL inventory read model | migration, read model, backfill script | Implemented; operational migration/backfill required |
| Finding/remediation register | scripts/finding_register.py and API | Implemented prototype |
| Candidate version discovery | scripts/remediation/version_intelligence.py | Implemented for Maven/npm |
| Compatibility dispatcher/worker | scripts/remediation/* and deploy/compatibility-workers.yaml | Implemented prototype with limits |
| Multi-module Maven transitive ownership | PR #167 and worker | Incomplete; fail-closed |
| Private worker source checkout | Not in worker contract | Not implemented |
| Cross-stage final completeness gate | Partial stage checks/manifests | Further hardening required |
| Customer-hosted/air-gapped product | Architecture docs only | Future direction |

## 7. Known risks and limits

- Older docs describe earlier prototype states; use this consolidated architecture and decisions register for current state.
- Maven/npm graph collection exists; other ecosystems are discovery-only.
- npm collection is lockfile-based and avoids dependency installation.
- Maven/npm version evaluators have ecosystem-specific limitations; unknown semantics remain undetermined.
- Maven impact analysis is more complete than npm impact analysis.
- Graph snapshots are stored as JSON documents; relational graph indexing/object storage may be needed at scale.
- Inventory read-model migration/backfill is operationally separate from immutable source assessment records.
- Worker is public-repository-only; private credentials are not implemented.
- Worker NetworkPolicy allows public TCP 80/443 rather than FQDN allowlisting.
- No complete lease expiry/requeue recovery exists for abrupt worker/node loss.
- Worker stores SBOM digest/metadata; full SBOM retention in external artifact storage remains incomplete.
- Multi-module/transitive Maven ownership for amqp-client remains unresolved. PR #167 is a narrow parent-chain correctness fix.
- A passed compatibility job still requires human review.

## 8. Repository map

- .github/workflows/: assessment orchestration, reusable collectors, CI, image publishing, evidence replay/import.
- scripts/: inventory, discovery, graph normalization, OSV, impact, ingestion, evidence, finding register, remediation intelligence/worker.
- evidence/schemas/: graph, finding, triage, manifest contracts.
- dashboard/app.py: FastAPI, OIDC, ingestion, graph/read APIs, finding/remediation/compatibility APIs.
- dashboard/inventory_read_model.py and dashboard/migrations/: relational inventory/advisory read model.
- dashboard/static/: overview, advisories, compatibility, remediation UI.
- deploy/: API, dispatcher, worker namespace, RBAC, NetworkPolicy and K3s configuration.
- docs/architecture/: component designs and ADRs.
- tests/: pipeline, inventory, graph, OSV, dashboard and worker tests.

## 9. Related documents

- [Architecture decisions](decisions.md)
- [ADR-0001 — Multi-ecosystem assessment](adr-0001-multi-ecosystem-assessment-architecture.md)
- [Unified NiFi assessment](unified-nifi-assessment.md)
- [Direct OSV/version assessment](direct-osv-version-assessment.md)
- [Vulnerability-to-module impact](vulnerability-module-impact.md)
- [Finding lifecycle](finding-lifecycle.md)
- [Persistent Finding & Remediation Register](finding-register.md)
- [Remediation Engine v1](remediation-engine-v1.md)
- [Compatibility validation](compatibility-validation-v1.md)
- [K3s compatibility workers](k3s-compatibility-workers.md)
- [Dashboard v2](dashboard-v2.md)
- [Customer-controlled execution](customer-controlled-execution.md)
- [K3s API/PostgreSQL deployment](../deployment/k3s-postgres-migration.md)
- [Project context and recent decisions](../../project-context.md)


### Compatibility occurrence evidence update

Compatibility job context now separates selected effective paths from all canonical associated occurrences. The API matches each inventory association to its module-local normalized graph edge using module selector and occurrence index, reconstructs all bounded simple root-to-edge paths, and preserves selected/omitted status and omission reason. Completeness/truncation metadata is explicit. The worker rejects incomplete Maven occurrence evidence, uses selected paths as the only edit scope, and includes all associated Maven modules in before/after dependency-tree validation, builds, and tests. This prevents omitted module occurrences from disappearing from validation while preserving the fail-closed Maven ownership rule.


## 2026-12-26 runtime architecture update — PR #184

**This section supersedes the earlier K3s-dispatcher compatibility topology in this document.** The K3s dispatcher is retained only as an inactive rollback artifact; the active compatibility orchestration path is central GitHub Actions.

### Current compatibility execution path

```mermaid
flowchart LR
  Reviewer["Authenticated reviewer"] --> UI["EOSA dashboard"]
  UI --> API["FastAPI API"]
  API <--> DB[("PostgreSQL")]
  API -->|"GitHub App installation token; workflow_dispatch(job_id)"| GH["Central GitHub Actions workflow"]
  GH -->|"workflow-start callback + shared callback bearer"| API
  API -->|"captured job context + short-lived job token"| GH
  GH --> RUNNER["GitHub-hosted ubuntu-latest runner"]
  RUNNER --> IMG["Build dashboard/worker.Dockerfile"]
  IMG --> WORKER["Resource-limited worker container"]
  WORKER --> RESULT["Terminal result.json"]
  RESULT -->|"separate authenticated Actions submission"| API
  API --> DB
  API --> UI
```

The workflow_dispatch input contains only the opaque job ID. Source repository, pinned commit, candidate version, module scope, and other execution context are retrieved from the API's persisted job record through the authenticated workflow-start callback. The worker executes in a container on the GitHub-hosted runner; it is not a Kubernetes Job in the active path.

### Runtime deployment facts observed 2026-12-26

- API image deployed: `ghcr.io/mountaingoat-oss/enterprise-open-source-assurance:dc1eca106298ac426ad98783351d8b0f46e5186e` (PR #184 merge commit).
- API Deployment rollout completed; replacement pod reached `1/1 Running`; startup and health endpoint returned successfully.
- GitHub App configuration is supplied to the API through Kubernetes Secret `eosa-github-app` and deployment environment references. Secret values are intentionally not documented.
- `eosa-api.mountaingoat.in` is publicly served through host Nginx TLS and proxied to the API ClusterIP. The Kubernetes API Service itself remains ClusterIP-only.
- Legacy `eosa-worker-dispatcher` in `eosa-workers` is scaled to zero; no worker namespace Pods remained at the time of verification. Its manifest is retained for rollback only.

### Dispatch protocol and security boundaries

1. API persists a queued compatibility job.
2. API creates a short-lived GitHub App JWT, exchanges it for an installation token, and dispatches the configured workflow with only `job_id`.
3. Workflow calls the API workflow-start endpoint with the shared callback bearer. The API validates the run URL/repository and job state, then returns the persisted job context and a job-scoped worker token.
4. Workflow builds and runs the existing worker container with resource limits; the API never runs candidate build scripts.
5. Worker writes terminal result.json. A separate GitHub Actions step submits it using the job-scoped token; API validates and persists the result. Worker execution and result submission are distinct stages.
6. Workflow failure/cancellation calls the failure callback.

The callback currently authenticates with a shared bearer secret, not GitHub OIDC token verification. Treat that as a hardening gap. The worker supports only allowlisted public source repositories. Workflow reruns for a job already bound to a prior run/attempt are not yet supported cleanly.

### Validation status

PR #184 established the GitHub Actions runtime; PRs #206–#207 refined ordered gate execution and terminal evidence handling. CI and API/worker image publication passed on the PR #207 merge commit. **A complete controlled compatibility job with all required gates passing has not yet been demonstrated end to end**; the NiFi amqp-client case remains inconclusive at Maven ownership.

### Legacy K3s compatibility components

The dispatcher/Job topology described in earlier sections and in `k3s-compatibility-workers.md` is historical/rollback-only for the current deployment. Do not use it as the active architecture description. The worker Dockerfile and worker implementation remain reused by the GitHub-hosted runner workflow.


## Advisory-driven compatibility remediation — decision update (2026-12-27)

Compatibility validation follows D-025 and the normative [compatibility validation contract](compatibility-validation-v1.md). EOSA must not act as a general dependency-upgrade bot: a version change is eligible only to remediate an applicable advisory affecting the selected dependency occurrence, and only after the actual declaration/property owner and its impact scope are proven.

The Remediation Intelligence page is already the evidence workbench. It exposes assessment/package context, advisory matches and version applicability, candidate versions with per-advisory assessments and publication metadata, and module/dependency occurrence evidence. Compatibility validation must consume and bind this existing evidence rather than reimplementing advisory matching, candidate ranking, inventory reconciliation, or graph exploration. The durable job must capture the selected advisory scope and candidate evidence (or immutable references/digests) in addition to its current candidate version, source commit and dependency context. The current create-job request's candidate-version-only contract is a known gap.

The execution gate is the conjunction of advisory applicability, selected/effective occurrence status, and proven declaration ownership. Omitted/conflicting occurrences and selected-but-unaffected occurrences are not edit targets. All associated modules remain relevant to validation so collateral changes can be detected. A shared upstream owner may be changed only after its effect on every controlled path/module is established and recorded; otherwise the worker must make no edit and return inconclusive.

Expected advisory-driven version changes are not dependency conflicts solely because the original and candidate graphs differ. Conflict analysis must identify unintended mediation, incompatible constraints, unresolved dependencies and collateral graph changes. The compatibility contract defines the six stages, reuse map, eligibility matrix and per-occurrence audit evidence.

### Compatibility occurrence scope provenance (PR #200)

Compatibility job context uses the Graph Explorer occurrence resolver for raw dependency scope. Explicit edge scope wins, followed by scope metadata in edge attributes, then the trailing Maven scope encoded in the target coordinate. Canonical association scope metadata is a final fallback. The API preserves raw Maven values such as compile and test; it does not infer scope from module type or dependency-path position. The same extraction applies to remediation-target occurrences and related-version context-only occurrences. If none of these sources provides a supported value, scope remains absent/unknown.

The reference amqp-client validation confirms the canonical inventory + graph join now retains selected 5.38.0 context paths alongside the omitted 5.35.0 and selected 5.35.0 target occurrences. Related-version rows remain context-only and do not increase remediation-target counts.


## 2026-12-27 — Ordered compatibility gates and terminal evidence lifecycle

PRs #206 and #207 establish the current compatibility workflow contract. The central Actions workflow performs preparation, builds the isolated worker container, runs the worker, submits one terminal result to EOSA in a separate step, publishes the authoritative summary/artifact, and enforces the final decision. The worker owns gate decisions; Actions reporting steps do not execute gates by rereading JSON.

The worker evaluates advisory eligibility first, then dependency ownership and collateral scope, then candidate graph integrity, followed by dependency resolution/conflict checks, builds/tests, and fresh SBOM/security reassessment. If a later stage stops, the worker preserves completed checks and evidence; only unreached checks are `not_run`. Terminal partial results are submitted after execution for audit. API acceptance of a result and a green Actions run are not remediation passes.

Maven owner and collateral-consumer resolution is preflighted before any POM is edited. Transitive dependency paths are diagnostic evidence, not proof of an editable version owner. Unknown ownership remains inconclusive and must not trigger a speculative dependencyManagement override. The NiFi amqp-client transitive ownership case remains open.

The active compatibility execution path is GitHub Actions, not K3s worker Jobs. The K3s dispatcher deployment/manifests remain inactive rollback artifacts pending end-to-end validation and rollback review. See [Compatibility validation contract](compatibility-validation-v1.md) and [D-028](decisions.md).


## 2026-12-28 current-state update — remediation Gate 2/3 and evidence presentation

The following changes are implemented on `main` through PRs #223–#229 and refine the remediation worker contract described above.

### Maven ownership evidence (PR #223)

Gate 2 now distinguishes the upstream artifact POM/BOM/property that supplies a transitive dependency version from the selected consumer POM where a scoped `dependencyManagement` override may be applied. These are different locations and must be represented separately in evidence. The consumer override is not an edit to the upstream artifact. Selected-owner properties and unresolved ownership remain fail-closed; non-controlling collateral declarations are retained as collateral evidence.

### Effective Maven baseline and candidate comparison (PRs #224–#226)

The immutable assessment graph remains the authority for source commit, canonical package identity, module associations, occurrence selection, and omitted/conflicting evidence. It is not the effective Maven before-state because it may retain conflict-loser versions and repeated observations.

For the selected application module, the worker now captures a fresh pre-edit Maven dependency tree and a post-edit candidate tree using the same pinned Dependency Plugin, root reactor POM, `-pl <module> -am` selection, parser, and normalization. It checks that the pre-edit Maven-resolved target version equals the selected occurrence's installed-version evidence, then requires the candidate tree to resolve exactly to the requested candidate and rejects unrelated effective dependency changes. A mismatch or inability to capture/parse the pre-edit tree is inconclusive and prevents edits or a pass.

The structured Gate 3 evidence exposes `expected_installed`, `pre_edit_maven_resolved_versions`, `expected_candidate`, and `candidate_resolved_versions`. These values are scoped to the selected module's selected occurrence; they must not be read as one package-wide version claim across all module associations.

### Selected-module reactor build/test and OSV failure isolation (PR #228)

Build and unit-test commands execute from the pinned repository root using `-pl <selected-module> -am`. Required reactor prerequisites are built from source; the application build/test verdict and test-report evidence are scoped to the selected application module.

The worker's current Maven execution scope is the selected remediation module set. It does not yet claim that all canonical module associations, including omitted/conflicting occurrences, have each been independently rebuilt and tested. Those associations remain required context for ownership/collateral analysis, and explicit multi-module validation remains a known coverage gap.

Fresh OSV batch reassessment recursively bisects HTTP 400 rejected batches to isolate invalid or unsupported PURLs while continuing valid component queries. Any rejected component or remaining protocol/transport failure makes the reassessment inconclusive; partial success is not a clean result.

### Gate evidence presentation (PRs #227 and #229)

The Remediation Intelligence gate layout now wraps nested evidence and long identifiers within responsive cards. Intermediate widths use two columns with the final gate spanning the row; narrow layouts stack cards and evidence fields. These are presentation-only changes and do not change the worker's evidence or verdict contract.

### Latest implementation references

- PR #223 — reactor-aware Maven dependency trees and truthful Gate 2 ownership evidence.
- PR #224 — parse Maven dependency-plugin reactor execution markers.
- PR #225 — preserve complete Maven reactor output for project-section parsing.
- PR #226 — compare equivalent pre-edit and candidate Maven reactor graphs; enforce installed-version baseline parity.
- PR #227 — responsive wrapping for remediation gate evidence.
- PR #228 — selected-module reactor builds/tests and resilient OSV batch isolation.
- PR #229 — Gate 3 evidence layout and overflow correction.

The normative details and field definitions are in [Compatibility validation](compatibility-validation-v1.md). The corresponding architecture decisions are recorded in [decisions.md](decisions.md).


## Authoritative runtime and implementation snapshot — 2026-12-29

This section is the current-state correction for earlier diagrams or prose in this document that still show K3s worker dispatch as active. The API and dashboard run in K3s; compatibility execution is dispatched to central GitHub Actions. The K3s dispatcher in `eosa-workers` is inactive/rollback-only and must remain at zero replicas during normal operation.

```mermaid
flowchart LR
  Reviewer["Reviewer / Dashboard"] --> API["EOSA FastAPI API on K3s"]
  API <--> DB[("PostgreSQL in eosa-postgres")]
  API -->|"GitHub App: workflow_dispatch with opaque job_id"| Actions["Central GitHub Actions"]
  Actions --> Runner["GitHub-hosted runner"]
  Runner --> Build["Build dashboard/worker.Dockerfile"]
  Build --> Worker["Isolated compatibility worker container"]
  Worker --> Source["Allowlisted source repository at pinned commit"]
  Worker --> Maven["Maven / package registries"]
  Worker --> OSV["OSV API"]
  Worker --> Result["Terminal result.json"]
  Result --> Submit["Separate authenticated result submission"]
  Submit --> API
  API --> UI["Persisted checks, evidence and job status"]
  UI --> Reviewer
```

### Current compatibility execution contract

The API persists immutable job context and dispatches only an opaque job ID. At workflow start, the runner retrieves that context from the API. Actions builds the worker image from the EOSA checkout; the active workflow does not depend on the published GHCR worker image for execution. The worker performs ordered advisory eligibility, dependency-owner/collateral preflight, candidate graph integrity, selected-module build/test and fresh security reassessment. It writes terminal `result.json`; a separate Actions step submits the result. API acceptance and green workflow completion do not equal remediation success. Missing or inconclusive required evidence is not a pass; human approval remains mandatory.

### Current source and image baseline

- Reviewed `main`: `8cafbefa16a0814899768df9c6ed173a77a552bb` (2026-12-28; PR #235).
- PR #234 (`e5cb864c9280e1b07e5c9cb5dfd0765782f1ed5b`) fixed compatibility Maven toolchain and OSV finding evidence.
- PR #235 (`8cafbefa16a0814899768df9c6ed173a77a552bb`) added Temurin Java 21 JDK to the worker image and verified `java`, `javac`, and Maven.
- API and worker images are separate artifacts with separate publish workflows/tags. The Actions execution path builds the worker Dockerfile on the hosted runner; do not infer that a worker image publish is required for each validation run.

### Current assessment and remediation boundaries

- Unified NiFi assessment pins one source commit and combines Syft, Maven graph collection, supported npm lockfile graph collection, ecosystem discovery, canonical inventory reconciliation, direct OSV assessment, authenticated ingestion and graph persistence.
- Maven and npm package-lock v2/v3 graph support are integrated at the levels described in the workflow contract. Python, Go, Rust, Yarn and pnpm are discovery-only; discovery is not graph resolution.
- Maven impact is implemented; npm impact/compatibility parity is incomplete.
- Canonical inventory is the package population for direct OSV assessment. Package/advisory match, installed-version applicability, selected dependency presence, reachability, exploitability and remediation verification are separate evidence dimensions.
- Candidate discovery is not compatibility proof. Only advisory-eligible selected/effective occurrences with proven edit ownership can enter a permitted remediation edit. Omitted/conflicting occurrences remain evidence and collateral scope, not automatically actionable upgrades.
- Current Maven worker execution is selected-module scoped. `-pl <selected-module> -am` builds required reactor prerequisites; the reported application build/test scope is the selected module. Do not claim every canonical module association has been independently built/tested.

### Current known gaps and operational cautions

Private source checkout, FQDN egress restrictions, GitHub OIDC callback verification, robust interrupted-job lease/retry recovery, full artifact retention, complete multi-module build/test coverage, npm remediation parity, additional ecosystem graph collectors, and production multi-tenant controls remain open. API memory/OOM behavior on Start Validation is a separate operational concern; a prior observed OOMKilled pod and live-vs-manifest resource drift must be resolved with measurements before changing limits.

For the dated implementation chronology, see [`../STATUS.md`](../STATUS.md). For binding decisions, see [`decisions.md`](decisions.md).
