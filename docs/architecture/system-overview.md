# EOSA System and Technology Architecture

**Status:** Current architecture overview. Component implementation status is described in the linked design documents; this page is not a deployment attestation.

## 1. System context

EOSA coordinates source assessment, package inventory, vulnerability analysis, dependency impact, remediation and evidence presentation. Assessment source and primary evidence are intended to remain customer-controlled. The current repository also contains a private prototype dashboard and k3s compatibility-validation workers; consult the component documents for their specific implementation limits.

```mermaid
flowchart LR
    Reviewer["Engineering / Security Reviewer"]
    UI["EOSA Dashboard"]
    API["EOSA API"]
    DB[("EOSA PostgreSQL / SQLite")]
    Repo["GitHub Source Repository"]
    Maven["Maven Central"]
    Npm["npm Registry"]
    OSV["OSV Advisory Database"]
    Worker["Isolated Validation Worker"]
    Evidence["Assessment & Validation Evidence"]

    Reviewer --> UI
    UI <--> API
    API <--> DB
    API --> Worker
    Worker --> Repo
    Worker --> Maven
    Worker --> Npm
    Worker --> OSV
    Worker --> Evidence
    Evidence --> API
    API --> DB
    UI --> Evidence
```

## 2. Technology architecture

The diagram groups technologies by responsibility. Exact versions, deployment values, and implementation status belong in the deployment and workflow documents rather than being inferred from this logical view.

```mermaid
flowchart TB
  subgraph Experience["Experience Layer"]
    Dashboard["Web Dashboard"]
  end

  subgraph Control["Control Plane"]
    API["Python FastAPI"]
    Auth["Authentication / Authorization"]
    Persistence["SQLAlchemy data access"]
    Database[("PostgreSQL / SQLite")]
  end

  subgraph Orchestration["Assessment & Worker Orchestration"]
    Dispatcher["Kubernetes Worker Dispatcher"]
    Jobs["Kubernetes Job per validation"]
  end

  subgraph Execution["Isolated Execution Plane"]
    Checkout["Git checkout at pinned commit"]
    MavenBuild["Maven dependency resolution / build / tests"]
    NpmBuild["npm dependency resolution / build / tests"]
    SBOM["Syft — CycloneDX SBOM"]
    Security["OSV reassessment"]
    Logs["Execution logs and evidence"]
  end

  subgraph External["External Sources"]
    GitHub["GitHub"]
    MavenCentral["Maven Central"]
    NpmRegistry["npm Registry"]
    OSVDB["OSV"]
  end

  Dashboard <--> API
  API <--> Auth
  API <--> Persistence
  Persistence <--> Database
  API --> Dispatcher
  Dispatcher --> Jobs
  Jobs --> Checkout
  Checkout --> GitHub
  Checkout --> MavenBuild
  Checkout --> NpmBuild
  MavenBuild --> MavenCentral
  NpmBuild --> NpmRegistry
  MavenBuild --> SBOM
  NpmBuild --> SBOM
  SBOM --> Security
  Security --> OSVDB
  Jobs --> Logs
  Logs --> API
```

## 3. k3s deployment and trust boundaries

The following view describes the compatibility-validation deployment documented in [Kubernetes compatibility workers](k3s-compatibility-workers.md). It distinguishes the API namespace, dispatcher/job namespace, and disposable execution pod.

```mermaid
flowchart TB
  subgraph Cluster["Customer-managed k3s cluster"]
    subgraph ApiNs["Namespace: eosa-api"]
      API["EOSA API"]
      DB[("EOSA Database")]
      API <--> DB
    end
    subgraph WorkerNs["Namespace: eosa-workers"]
      Dispatcher["Worker Dispatcher"]
      Job["Kubernetes Job"]
      Pod["Disposable Validation Worker Pod"]
      Dispatcher --> Job --> Pod
    end
    API -->|"Queued job / claim API"| Dispatcher
    Pod -->|"Authenticated evidence submission"| API
  end

  subgraph Outside["Restricted outbound dependencies"]
    GitHub["GitHub source"]
    Maven["Maven Central"]
    Npm["npm Registry"]
    OSV["OSV"]
  end

  Pod --> GitHub
  Pod --> Maven
  Pod --> Npm
  Pod --> OSV
```

## 4. Core evidence flow

EOSA binds evidence to an assessment identity and immutable source commit. Candidate validation adds a candidate version and a job identity. A check that was not executed must remain visibly unexecuted; the evaluator must not infer a pass from missing evidence.

```mermaid
sequenceDiagram
  actor Reviewer
  participant UI as EOSA Dashboard
  participant API as EOSA API
  participant DB as EOSA Database
  participant D as Worker Dispatcher
  participant K as Kubernetes Job
  participant W as Isolated Worker

  Reviewer->>UI: Select package and candidate
  UI->>API: Start validation
  API->>DB: Persist queued job and source commit
  D->>API: Claim queued job
  D->>K: Create isolated Job
  K->>W: Start disposable worker
  W->>W: Checkout exact commit and apply candidate
  W->>W: Resolve, build, test, generate SBOM, reassess OSV
  W->>API: Submit checks, artifacts and execution metadata
  API->>DB: Persist evidence and evaluation
  UI->>API: Poll job/result
  API-->>UI: Decision and evidence
  UI-->>Reviewer: Display result and incomplete checks
```

## 5. Architecture constraints

- The API/control plane does not execute candidate application build scripts.
- Candidate execution occurs in a disposable worker with least privilege, resource limits, and restricted network access.
- Jobs are bound to an immutable source commit.
- Dependency ownership must be proven before a transitive dependency is changed. An unscoped override is prohibited.
- Compatibility validation must cover every canonical application-module association in scope, retaining omitted/conflicting graph occurrences as evidence.
- Missing required checks, incomplete module coverage, or unresolved dependency ownership result in an inconclusive outcome.
- A compatibility result is evidence for human review; it is not an automatic approval or recommendation.

## 6. Related documents

- [Compatibility validation contract](compatibility-validation-v1.md)
- [k3s worker deployment and security](k3s-compatibility-workers.md)
- [Multi-ecosystem assessment architecture](adr-0001-multi-ecosystem-assessment-architecture.md)
- [Project context and decision log](../../project-context.md)


## Current runtime correction — 2026-12-26

The compatibility execution diagram above represents the earlier K3s dispatcher model. PR #184 changed the active path: the API now dispatches a central GitHub Actions workflow via GitHub App; a GitHub-hosted runner builds and runs the existing worker container; the worker returns evidence using a job-scoped token. The K3s dispatcher is scaled to zero and retained only for rollback. See [consolidated architecture](eosa-architecture.md) and [compatibility validation contract](compatibility-validation-v1.md). End-to-end job completion is not yet verified.


## Current deployment correction — 2026-12-29

The earlier K3s dispatcher diagrams above are historical and are superseded for active compatibility execution. The API/dashboard and PostgreSQL remain on K3s; the API dispatches an opaque job ID to central GitHub Actions using a GitHub App. A GitHub-hosted runner builds the isolated worker from `dashboard/worker.Dockerfile`, executes ordered checks, and submits terminal evidence separately to the API. The legacy K3s dispatcher is inactive/rollback-only. See `eosa-architecture.md` and `compatibility-validation-v1.md` for the normative topology. Current implementation baseline is main `8cafbefa16a0814899768df9c6ed173a77a552bb`.