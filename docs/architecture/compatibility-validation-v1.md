# Compatibility validation contract (v1)

**Current runtime:** central GitHub Actions orchestration with an isolated worker container.  
**Supersedes:** the earlier K3s dispatcher/Job execution model for normal operation. The K3s manifests and `docs/architecture/k3s-compatibility-workers.md` are retained for rollback/reference only.

## 1. Responsibilities and trust boundaries

- **EOSA API (K3s):** authenticates reviewers and workflow callbacks, persists immutable compatibility job context, dispatches the central workflow through a GitHub App, issues a short-lived job-scoped result token, validates submitted results, persists evidence and serves the dashboard.
- **GitHub Actions:** orchestrates the run, retrieves the immutable job context, builds the worker image from the checked-out EOSA implementation, executes the worker container on a GitHub-hosted runner, submits the terminal result, publishes the run summary/artifact and enforces the final decision.
- **Compatibility worker container:** checks out the exact pinned application source commit in a disposable workspace, evaluates advisory eligibility, resolves dependency ownership, applies a permitted candidate change, validates the resolved graph, runs builds/tests and generates fresh security evidence. It writes `result.json`; it does not submit results directly to EOSA.
- **PostgreSQL:** accessed only by the API. GitHub Actions and the worker never connect directly to the database.
- **Human reviewer:** retains approval authority. A passing technical result is eligible for review; it does not auto-approve, merge, close findings or accept risk.

The worker runs inside a resource-limited container on the GitHub-hosted runner. This is an isolated execution boundary, not a claim that the GitHub-hosted runner is customer-owned infrastructure. Customer-hosted/air-gapped execution remains a future deployment option.

## 2. Active topology

```mermaid
flowchart TB
  Reviewer["Reviewer — EOSA dashboard"]
  subgraph K3s["EOSA platform on K3s"]
    API["FastAPI API — auth, job lifecycle, evidence validation"]
    DB[("PostgreSQL")]
    API <--> DB
  end
  subgraph GitHub["Central GitHub Actions"]
    Dispatch["workflow_dispatch — opaque job ID"]
    Callback["Authenticated start callback — immutable job context"]
    Runner["GitHub-hosted runner"]
    Image["Build isolated worker image"]
    Worker["Worker container — ordered gates"]
    Result["result.json — terminal checks + evidence"]
    Submit["Separate terminal-result submission step"]
    Summary["Actions summary + artifact + final enforcement"]
    Dispatch --> Callback --> Runner --> Image --> Worker --> Result --> Submit --> Summary
  end
  Reviewer --> API
  API -->|"GitHub App dispatch"| Dispatch
  Callback <-->|"job context + short-lived job token"| API
  Submit -->|"HTTPS result API"| API
  API --> DB
  API --> Reviewer
```

The dispatch input contains only the opaque job ID. The workflow-start callback retrieves the persisted job context and a job-scoped token. The API uses a GitHub App installation token for dispatch; callback authentication and result-submission authentication are separate credentials. Secret values must never be documented or emitted into logs/artifacts.

## 3. Ordered validation lifecycle

Preparation and reporting are orchestration concerns. The worker owns the actual gate decisions; post-hoc Actions steps must not be represented as gate execution.

1. **Prepare immutable context.** Reviewer creates a job. API binds package identity, candidate, assessment, source repository/commit, selected occurrences/modules, omitted/context occurrences, advisory evidence and dependency graph context. Workflow retrieves that captured job document.
2. **Prepare isolated execution.** GitHub Actions checks out the EOSA worker implementation, builds `dashboard/worker.Dockerfile`, and runs the container with resource limits and the allowlisted source-repository configuration. Worker checks out and verifies the exact application commit.
3. **Gate 1 — advisory eligibility.** Verify exact canonical package identity; evaluate the installed version against every bound advisory; evaluate the candidate against the same advisory ranges. Every advisory must establish installed-version impact and candidate safety. Missing, mismatched, ambiguous, malformed or non-comparable evidence is inconclusive and no source edit is allowed.
4. **Gate 2 — dependency ownership and collateral scope.** Resolve the actual declaration/property owner for every selected, affected occurrence. Identify all modules/paths/occurrences controlled by each owner, including omitted or advisory-unaffected consumers. Preflight every owner and collateral impact before the first source edit. If any selected occurrence lacks a proven owner, or collateral impact cannot be bounded and accepted, stop without partial edits.
5. **Apply candidate and Gate 3 — execution integrity.** Apply only the proven owner change(s). Resolve the candidate dependency graph and verify the intended version in every target occurrence. Preserve omitted, unaffected and context-only occurrences; explain expected changes separately from unintended conflicts. A dependency path proves presence, not edit ownership.
6. **Build and test.** Build all affected modules and run meaningful tests. Missing, skipped, or non-representative test evidence is not a pass.
7. **Fresh security reassessment.** Generate a fresh candidate SBOM and reassess it against current security data/policy. Preserve baseline and candidate evidence and distinguish fixed, remaining, newly introduced and unassessed findings.
8. **Write terminal result.** Worker writes one structured `result.json` containing per-check status, summaries and supporting evidence. If execution stops early, completed gate outcomes/evidence remain intact; only checks not reached are `not_run`. Exceptions must not reset prior results.
9. **Submit after execution.** A separate GitHub Actions step submits the terminal JSON to the authenticated EOSA result endpoint. The worker itself does not call the API. Submission success means EOSA accepted the result document; it does not mean the remediation passed.
10. **Publish and enforce.** Actions publishes the authoritative result summary and downloadable evidence artifact, then enforces the aggregate. A failed check fails; any missing, not-run, not-configured, unknown or inconclusive required check means inconclusive/not approved. All required checks passing means eligible for human review only.

```mermaid
flowchart TD
  A["Prepare immutable job context"] --> B["Build isolated worker and verify pinned source"]
  B --> C{"Gate 1: advisory eligibility"}
  C -->|"not eligible / inconclusive"| X["Stop; preserve evidence"]
  C -->|"passed"| D{"Gate 2: owner + collateral preflight"}
  D -->|"unproven / unsafe"| X
  D -->|"passed"| E["Apply candidate edit"]
  E --> F{"Gate 3: resolved graph integrity"}
  F -->|"failed / inconclusive"| X
  F -->|"passed"| G["Build affected modules + tests"]
  G --> H["Fresh SBOM + security reassessment"]
  H --> I["Write terminal result.json"]
  X --> I
  I --> J["GitHub Actions submits result to EOSA"]
  J --> K["Publish evidence + enforce final decision"]
  K --> L["Human review; no automatic approval"]
```

## 4. Gate and result semantics

Statuses are evidence states, not workflow-step colours:

- `passed`: required evidence exists and the defined condition was demonstrated.
- `failed`: evidence demonstrates a prohibited/failed condition.
- `inconclusive`: evidence is missing, ambiguous, unsupported or insufficient to decide.
- `not_run`: execution did not reach the check.
- `not_configured`: a required check could not be run because the capability/configuration is absent.

A green GitHub Actions job can mean that orchestration/reporting completed correctly even when the remediation decision is inconclusive or rejected. The authoritative remediation decision is the structured worker result and EOSA's conservative aggregation, not the workflow conclusion alone.

The worker's execution state is cumulative. A later Gate 2 or execution exception must not erase a completed Gate 1 result. Terminal partial results are submitted for audit after execution stops; result submission is deliberately separate from execution.

## 5. Advisory and occurrence eligibility

EOSA is advisory-scoped remediation, not a general dependency-upgrade bot. A newer version alone is not a remediation reason.

- Bind evidence to exact canonical package ID and PURL, assessment and pinned source commit.
- Every selected advisory must establish that the installed version is affected and the candidate is outside its affected range.
- Evaluate every selected, affected occurrence. Do not silently omit an association.
- Omitted/conflicting occurrences remain evidence and validation scope, not automatic edit targets.
- Selected but advisory-unaffected occurrences must not be upgraded.
- Related-version/context-only occurrences are not remediation targets.
- Reuse the assessment's canonical inventory, advisory applicability and graph evidence; do not reconstruct scope from mutable dashboard state.

## 6. Maven ownership and edit safety

The selected module's own POM is the starting point. Respect Maven `relativePath` semantics; an empty `<relativePath/>` disables local parent lookup. Do not fabricate, fetch or edit an external parent.

A transitive dependency path shows how a package enters a module; it does not prove which upstream declaration/property owns its version. The worker must identify the actual editable owner and every consumer controlled by it. Shared properties require collateral-consumer analysis. Preflight all target owners and collateral scope before modifying any POM. No blind module-level `dependencyManagement` override is permitted. If ownership or impact is unproven, stop inconclusively and leave the source unchanged.

Current known limitation: Maven transitive ownership for the NiFi `com.rabbitmq:amqp-client` case is not yet resolved. The selected `nifi-graph-processors` occurrence and omitted/conflicting `nifi-code-coverage` occurrence must both remain visible in the analysis. The graph path is diagnostic evidence only until the editable declaration owner and collateral effects are proven.

## 7. Required evidence contract

The terminal result must carry, at minimum:

- Job, assessment, package ID/PURL, installed/candidate versions, ecosystem, source repository and immutable source commit.
- Bound advisory IDs and per-advisory installed/candidate applicability evidence.
- Selected, omitted, unaffected and context-only occurrence/module identifiers and reasons.
- Ownership evidence: declaration/property file, owner chain, dependency paths, consumers and collateral analysis.
- Candidate edit/diff evidence and before/after resolved graph evidence.
- Dependency resolution and conflict analysis, including expected vs unexpected changes.
- Build/test commands, exit outcomes, module coverage and meaningful test evidence.
- Fresh candidate SBOM identity/digest and security reassessment outcome.
- Per-check status/summary, execution stop point, timestamps/tool versions where available.

Evidence integrity (hashes/signatures) does not by itself prove evidence correctness or coverage.

## 8. Deployment and operations

- API remains deployed in K3s (namespace `eosa-api`) and uses the existing PostgreSQL service/database. Do not create another database StatefulSet/PVC.
- Compatibility execution uses the central workflow `.github/workflows/compatibility-validation.yml`; it is dispatched by the API through the GitHub App.
- API and worker images have separate publish workflows. The worker image is built from the checked-out EOSA source during the central Actions run; the deployed K3s dispatcher image is not the active compatibility executor.
- The K3s `eosa-worker-dispatcher` Deployment and manifests are retained inactive/scale-zero for rollback until the GitHub Actions path has passed end-to-end validation and rollback requirements are reviewed.
- `EOSA_ALLOWED_SOURCE_REPOSITORIES` is a GitHub Actions repository secret containing allowed `owner/repository` slugs. Document the name and purpose, never its secret value.
- GitHub Actions calls the API over HTTPS and never connects directly to PostgreSQL.

## 9. Known gaps and acceptance criteria

- Prove end-to-end real-job behaviour: dispatch, callback, immutable context, worker execution, terminal submission, API persistence and dashboard display.
- Resolve Maven transitive ownership and shared-property collateral analysis for the NiFi reference case.
- Expand equivalent occurrence-aware ownership and validation to npm and other ecosystems only after collectors and evidence contracts support them.
- Harden callback authentication (GitHub OIDC verification), private-repository access, egress restrictions, interrupted-run recovery and artifact retention.
- Add meaningful module-level tests and fresh SBOM/security reassessment; do not treat a successful workflow, build or dependency update as proof of compatibility.
- Preserve human approval; EOSA must never auto-merge, accept risk or close findings solely from automated checks.


## Assessment graph reuse and selected-occurrence-only Maven edits

The immutable job context includes the normalized graph baseline for every associated module, bound to the assessment source commit. The worker must use that captured graph as its pre-edit baseline and must not rerun `mvn dependency:tree` against the original source merely to reconstruct it. After a permitted edit, the worker resolves candidate dependency trees for all associated modules and compares them with the captured baseline. Missing, commit-mismatched or incomplete baseline graph evidence is inconclusive; it is not silently replaced by a fresh original-source resolution.

For a transitive Maven package with no direct or inherited declaration in the selected module's local parent chain, a module-scoped `dependencyManagement` override is permitted only when all of the following hold: occurrence enumeration is complete; every occurrence of the package in that selected module is selected; the captured occurrence version agrees with the installed version; the selected module POM is not inherited by another reactor module; and all selected modules pass ownership preflight before any edit. The override is written only to that selected module POM. If any condition is not met, no source edit is made and ownership remains inconclusive.

Candidate verification checks every selected module resolves exactly the candidate, every omitted/non-target associated module retains its assessment version, and the full candidate dependency graph contains no unrelated component additions, removals or version changes. Build and test coverage continues to include all associated modules so collateral compatibility is assessed without widening the edit scope.


## Selected-module-only worker contract

The API retains the full assessment evidence in EOSA for traceability and user-facing remediation intelligence. Before dispatching GitHub Actions, it derives a versioned eosa.selected-module-remediation-context.v1 projection containing only explicitly selected module paths, their selected occurrence paths, their assessment graph baselines, and package identity. Omitted modules and their dependency paths are not included in the worker payload or Actions remediation-context summary.

The worker's module discovery, baseline comparison, ownership resolution, candidate graph verification, builds and tests operate only on those selected modules. Shared-parent and reactor inheritance checks remain mandatory: the worker must prove that an edit in a selected module cannot change a non-selected module through POM inheritance. If that boundary cannot be established, Gate 2 is inconclusive and no edit is made. This is a strict edit/execution scope boundary, not permission to ignore potential external collateral consumers.


## Gate 2 — Maven version ownership evidence

Gate 2 must expose a human-readable ownership trace, not merely the selected module POM or a proposed edit type. The trace must cover:

1. **Maven declarations:** dependency declarations for the exact groupId/artifactId, including version expression, scope, type and classifier, and the POM containing each declaration.
2. **Parent inheritance:** the module-to-parent POM chain resolved using Maven `relativePath` semantics.
3. **Properties and imported BOMs:** the property expression, the POM defining that property, and imported BOM coordinates/version expressions encountered along the chain. An imported BOM whose actual contents/owner cannot be resolved is explicitly unresolved, not treated as proven.
4. **Actual version owner:** exact repository path plus property or dependencyManagement declaration and effective installed version.
5. **Affected consumers:** every reactor POM consuming/inheriting the owner, separated into selected and non-selected consumers, with a collateral-impact decision.

A selected module POM is only the starting point; it is not automatically the version owner. EOSA uses Maven's `dependency:get` for POM artifacts only, driven by the immutable selected dependency paths, then recursively fetches and inspects the upstream artifact POMs, parent POMs and imported BOMs. It does not run `dependency:resolve` against the selected module in isolation: multi-module projects such as NiFi can depend on reactor SNAPSHOT artifacts that are unavailable outside the reactor. Upstream declarations establish provenance, while the selected consumer's effective dependency management determines the safe consumer-side edit point. A selected-module override is permitted only after upstream declaration evidence and complete selected-module occurrence/collateral preflight; unresolved POMs, parents, BOMs or ambiguous declarations leave Gate 2 inconclusive and prevent edits.

The worker traces local reactor POMs and Maven-resolved external artifact POMs represented by intermediate dependency-path nodes. It fetches only the POM coordinates required by those paths, avoiding unrelated reactor artifact resolution. Graph nodes may have a null PURL while retaining a canonical Maven coordinate (`groupId:artifactId:type:version[:scope]`); provenance traversal must parse that coordinate and use PURL only as a fallback. It recursively inspects cached parent POMs and imported BOMs, records exact target dependency declarations, and reports unresolved POM provenance. It does not mistake a dependency module's dependencyManagement section for control over the selected consumer. A selected-module dependencyManagement override is permitted only after an upstream declaration is found and occurrence enumeration, installed-version consistency, and reactor-inheritance collateral checks pass. Gate evidence records upstream POM paths, declaration expressions, parent/BOM traversal, unresolved items, occurrence preflight and the consumer-side edit point.


#### Selected-owner versus collateral Maven declarations

Gate 2 distinguishes declarations that control the selected consumer from declarations belonging to other modules encountered on the dependency path. An unresolved property on a declaration explicitly marked `controls_selected_consumer=false` is retained as collateral-consumer evidence, but does not block proof of the selected occurrence's owner. Unresolved properties on selected-owner declarations remain fail-closed. Collateral consumers are still assessed separately before a source edit is allowed.


#### Maven Gate 2 evidence and Gate 3 reactor resolution

For a transitive Maven dependency, Gate 2 reports two different locations explicitly: (1) the upstream artifact POM/property/BOM that declares the version, which may be external to the checked-out source repository and therefore not editable by EOSA; and (2) the selected consumer POM where a narrowly scoped `dependencyManagement` override may be applied. Evidence includes the upstream coordinate, declared version expression, resolved version, imported BOM coordinates, selected-occurrence preflight, any non-controlling path declarations, and the selected POM's reactor inheritors. It must not describe the consumer override as if it were the upstream version owner.

Gate 3 must resolve the candidate graph in Maven reactor context. Running `dependency:tree` against a nested module POM in isolation can leave sibling reactor artifacts (including test-scoped NiFi modules) as opaque leaves, omitting their transitive dependencies from the candidate graph. EOSA therefore runs the pinned Maven Dependency Plugin from the repository root with `-pl <selected-module> -am`, then extracts only the selected project's reactor section by its groupId/artifactId. The selected project's complete dependency tree is used for candidate verification; dependencies from prerequisite reactor projects are not unioned into the selected module's graph. If Maven does not emit the selected project section, Gate 3 fails with the reactor command, project header, dependency-tree excerpt, and target-path evidence retained in the structured result.


#### Full Maven reactor log retention for candidate graph parsing

The reactor-aware candidate graph command must pass complete Maven output to the project-section parser. The general subprocess helper may bound logs for ordinary commands, but applying a tail-only limit before parsing reactor output can discard per-project dependency-plugin markers that precede the final Reactor Summary. For the targeted reactor dependency:tree invocation, parsing receives the complete captured output; only diagnostic evidence persisted to the job result is bounded (for example, a selected-project excerpt and final output tail). This avoids false "selected project not found" failures caused by log truncation while keeping API result payloads bounded.


#### Gate 3 baseline parity: assessment inventory versus effective Maven graph

The immutable assessment graph remains authoritative for package identity, occurrence selection, source-commit binding, and omitted-occurrence scope. It is not directly comparable as a set to the candidate Maven `dependency:tree` graph: the assessment inventory can preserve multiple observed versions/conflict-loser nodes, while Maven's effective reactor tree reports the mediated graph and omits conflict losers or duplicate paths.

For selected Maven remediation, Step 2 therefore captures a pre-edit effective dependency tree for the selected module using the same pinned Maven Dependency Plugin, reactor selection (`-pl <selected-module> -am`), output-retention policy, project-section parser, and component normalization used after the edit. Gate 3 compares this pre-edit Maven tree to the post-edit candidate Maven tree. The assessment graph is retained separately and continues to validate source commit, mapped components and occurrence-level package evidence; it is not used as the effective-graph diff baseline.

This is a selected-module baseline capture, not a rediscovery of remediation targets and not a resolution of every affected module. It is required for an apples-to-apples before/after comparison. A pre-edit Maven baseline failure is inconclusive and prevents source edits; unrelated dependency changes remain fail-closed when comparing the two effective Maven snapshots.


#### Remediation gate evidence layout

The Remediation Intelligence gate cards use responsive, shrinkable grid tracks. Evidence key/value rows, nested lists and long Maven coordinates/module paths must wrap within the available card width; descendants must not impose intrinsic minimum widths that cause horizontal overflow. At intermediate widths, render two gate columns with the third card spanning the row; on narrow viewports, render one column and stack evidence labels above values. Keep evidence readable and selectable rather than clipping it in a horizontally scrolling inner region.


#### Selected-module build/test reactor scope and OSV batch isolation

For Maven remediation, build and unit-test validation must use the pinned repository root POM with `-pl <selected-module> -am`. Invoking Maven against the nested module POM with `-am` does not select the repository reactor and can cause sibling SNAPSHOT dependencies to be looked up in the local/remote repository rather than built from source. The reactor build may compile required prerequisite modules, while the reported build/test result and Surefire reports are scoped to the selected application module.

Fresh OSV reassessment batches versioned SBOM PURLs. If a batch is rejected with HTTP 400, EOSA recursively bisects that batch to isolate malformed or unsupported individual PURLs, while continuing queries for valid components. Individual rejected PURLs are recorded with version and response detail; any rejected component or remaining transport/protocol error keeps security reassessment inconclusive. A partial set of successful queries must never be reported as a clean security pass.


## 2026-12-28 implementation update — Maven Gate 2/3 correctness and execution scope

This section records the implementation merged through PRs #223–#228. It supersedes any earlier wording that implies the assessment graph itself is the effective Maven before/after comparison baseline, or that every associated application module is currently built and tested by the worker.

### Gate 2 — distinguish upstream version provenance from the consumer edit point (PR #223)

For a transitive Maven dependency, ownership evidence must distinguish:
- **Upstream version provenance:** the dependency declaration/property/BOM in the upstream artifact POM that introduced the resolved version. This POM may be external to the checked-out source and not editable by EOSA.
- **Consumer edit point:** a narrowly scoped `dependencyManagement` override in the selected consumer module, where permitted by proven ownership, occurrence consistency, and reactor-inheritance collateral checks.

The consumer override must never be described as though it edits the upstream POM. Gate 2 records upstream coordinates, declared expression, resolved version, imported BOM provenance, selected-occurrence preflight, collateral path declarations, and the consumer-side edit location. Non-controlling collateral declarations are retained as evidence without being confused with the selected consumer's owner. Unresolved selected-owner properties remain fail-closed.

### Gate 3 — use equivalent pre-edit and post-edit Maven reactor graphs (PRs #224–#226)

The immutable assessment graph remains authoritative for source-commit identity, package identity, module associations, selected/omitted occurrence evidence, and remediation scope. It is not an apples-to-apples effective dependency-tree baseline: it may preserve conflict-loser versions and duplicate observations that Maven's mediated `dependency:tree` output omits.

For the selected Maven module, the worker now:
1. Validates the immutable assessment graph and its source-commit binding.
2. Captures a fresh **pre-edit effective Maven dependency tree**.
3. Uses the pinned Maven Dependency Plugin from the repository root with `-pl <selected-module> -am`, extracting the selected project's own reactor section.
4. Applies the candidate edit only after the ownership preflight succeeds.
5. Captures the post-edit candidate tree using the same command, parser, and normalization.
6. Compares the two effective Maven snapshots, requiring the selected target to resolve exactly to the candidate and rejecting unrelated graph changes.

The worker also compares the pre-edit Maven target version with the selected occurrence's assessment-installed version. A mismatch is inconclusive/fail-closed and prevents the candidate from being treated as validated. A pre-edit tree failure or missing selected-project section also stops execution before source edits. Complete Maven output is retained in memory for parsing because dependency-plugin execution markers can occur well before the final Reactor Summary; only bounded diagnostics are persisted.

### Meaning of Gate 3 version fields

For each selected module, the worker's occurrence result includes:
- `expected_installed`: the version set taken from that module's selected occurrence evidence in the immutable assessment graph.
- `pre_edit_maven_resolved_versions`: the target version set actually resolved by the fresh pre-edit Maven reactor tree. This must equal `expected_installed`.
- `expected_candidate`: the candidate version requested for this remediation job.
- `candidate_resolved_versions`: the version set actually resolved by the post-edit Maven tree. This must equal the single expected candidate.

These fields are module/occurrence-scoped, not a package-wide statement across every module association. The candidate field is an expectation; it is not a success verdict. Only the corresponding Gate 3 result can establish that Maven resolved it.

### Current execution boundary — selected module versus all associations

The current worker contract requires its Maven execution scope to equal the selected remediation module set. The pre-edit and post-edit effective-tree comparison and the Maven build/test commands therefore operate on the selected application module, with `-am` building required reactor prerequisites. Build/test reporting and Surefire evidence are scoped to that selected application module.

Other canonical module associations, including omitted/conflicting occurrences, remain important immutable assessment evidence and must not be discarded from the remediation workbench. However, the current worker does **not** yet claim that every associated application module is independently rebuilt and tested. Shared-owner collateral analysis and explicit validation of additional affected modules remain required before EOSA can claim complete multi-module remediation coverage. This is a known limitation, not a pass.

### Build/test and fresh OSV reassessment hardening (PR #228)

Maven build and unit-test commands use the repository root POM and `-pl <selected-module> -am`; invoking a nested module POM in isolation can cause sibling reactor SNAPSHOT dependencies to be resolved from a repository rather than built from source. Prerequisite reactor projects may be compiled, but the reported application build/test result is scoped to the selected module.

Fresh OSV reassessment batches versioned SBOM PURLs. If an OSV batch is rejected with HTTP 400, EOSA recursively bisects it to isolate invalid/unsupported individual PURLs while continuing to query valid components. Rejected components and remaining transport/protocol failures are recorded and keep reassessment inconclusive. Partial successful queries must never be represented as a clean security pass.

### Remediation evidence presentation (PRs #227 and #229)

Gate evidence cards use responsive, shrinkable grid tracks. Long Maven coordinates, module paths, nested fields, and diagnostic lists must wrap within their cards without horizontal overflow. The three gate cards use two columns at intermediate widths, with the final card spanning the row, and stack on narrow screens. Presentation changes do not alter gate semantics or make missing evidence pass.


## Current implementation status — 2026-12-29

The active runtime is central GitHub Actions, not the legacy K3s dispatcher. The API stores immutable job context and dispatches an opaque job ID through a GitHub App. The hosted runner retrieves the context, builds `dashboard/worker.Dockerfile`, runs the isolated worker, and submits terminal `result.json` to the API in a separate step. The API alone accesses PostgreSQL. The K3s dispatcher remains zero-replica and rollback-only.

The worker includes the Java 21 JDK toolchain merged in PR #235. PR #234 fixed compatibility Maven toolchain and OSV finding evidence. The latest observed run `52334579159` passed dependency resolution, conflict checks, selected-module Maven build and unit tests (3 reports / 15 tests), but failed the fresh security reassessment because one OSV advisory matched `com.google.guava:guava:33.7.1-jre` (GHSA-xxph-c9ww-hj94 / CVE-2026-102554). This is a successful execution with a security gate finding, not a successful remediation.

Current Maven execution scope is selected-module only: pre-edit and candidate effective Maven trees are compared using the same root-reactor command; `-am` builds prerequisites, while application build/test reporting is scoped to the selected module. Other module associations remain evidence/collateral scope but are not all independently built/tested. Do not claim full multi-module validation.

A compatibility request with zero selected dependency paths is rejected by the API before job creation and GitHub dispatch. Omitted/conflicting occurrences remain evidence; inventory presence or a conflict field does not prove effective resolution. Determine the effective Maven tree and advisory relevance before proposing an upgrade. Do not weaken the selected-path guard.
