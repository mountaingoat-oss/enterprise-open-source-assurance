# EOSA Assurance Platform: dashboard v2

## Workspaces

The dashboard is organised around four views:

- **Assurance overview**: persistent finding posture, severity, module-impact identity resolution, assessment history and remediation state.
- **Dependency graph explorer**: immutable graph snapshots, source-commit binding, module inventory, selected/omitted occurrence counts and shortest selected dependency paths.
- **Remediation workspace**: searchable queue with severity and lifecycle filters; finding detail supports reviewer decisions, owner assignment, evidence references and event history.
- **Findings register**: persistent finding records with impact status, disposition and remediation filters.

The browser application uses the existing FastAPI session/OIDC authentication and same-origin write protection.

## Graph persistence model

The graph_snapshots table is separate from register_state so the large graph is not duplicated inside the finding-register JSON document. It stores assessment_id (primary key), source_commit, product, schema_version, graph_document, validated module/node/edge counts and created_at. The initial implementation stores one complete JSON snapshot as text in PostgreSQL or SQLite.

Before persistence the API validates the graph schema version, complete collection status, module coverage, unique module selectors, source commit, failed-module count and integrity errors. An assessment ID is immutable: an identical retry is idempotent; different graph content for the same ID returns HTTP 409.

## Machine ingestion

POST /api/graphs/ingest/github

- Bearer token: EOSA_INGEST_TOKEN
- Maximum request size: 100 MiB
- Requires assessment_id, source_commit, product and graph_document
- Rejects incomplete or commit-mismatched snapshots

The unified assessment workflow uploads the graph separately from findings/impact so graph size does not consume the existing 25 MiB findings-ingestion limit.

## Read APIs

- GET /api/graphs — graph snapshot inventory and validated counts
- GET /api/graphs/{assessment_id}/modules?q=&offset=&limit= — paginated module index
- GET /api/graphs/{assessment_id}/modules/detail?selector= — complete module node and edge occurrence data
- GET /api/graphs/{assessment_id}/paths?selector=&source=&target=&limit= — shortest paths over selected edges
- GET /api/remediation?status=&severity=&q= — remediation work queue

All read APIs require existing dashboard authentication. Module detail retains selected and omitted edge occurrences; path search traverses selected edges only.

## Semantics and limitations

- A selected dependency path establishes dependency presence, not code reachability, runtime loading or exploitability.
- Omitted Maven occurrences are retained as evidence but are not traversed by selected-path search.
- Graph snapshots are bound to the assessment source commit; the workflow verifies the commit before upload.
- Graph data is stored as one JSON document per assessment, not yet as normalised relational node/edge rows. At larger scale, move graph payloads to object storage and index modules/nodes/edges separately.
- The current browser SVG is an overview preview, not a substitute for raw graph data. It renders a bounded subset of a selected module; the API retains and returns the complete module graph. Large-module virtualisation, zoom/pan, neighbourhood expansion and graph export remain follow-on UI work.
- Existing disposition/remediation transitions remain authoritative. A missing finding in a later assessment never auto-closes it; verified remediation may be reopened when a finding reappears.
- No automated dependency changes or approvals are performed by this dashboard.

## Deployment

No new environment variables are required beyond existing dashboard configuration. Deploy the updated application, then run the unified assessment workflow to populate graph snapshots. Existing finding-register data is not migrated or rewritten; graph storage is created additively at application startup.

## Validation checklist

1. Run Python unit tests and compile checks.
2. Run the unified assessment and verify graph upload reports 720 modules and expected node/edge totals.
3. Confirm the same assessment ID appears in GET /api/graphs and source commit matches the findings assessment.
4. Query a known NiFi module and compare node/edge counts with the uploaded graph artifact.
5. Test shortest-path results against impact-analysis selected-edge traversal.
6. Exercise OIDC, same-origin protections, duplicate upload, mismatched commit, incomplete graph rejection and the 100 MiB limit.
7. Run browser QA on desktop and mobile before merging.


## Current-state clarification — 2026-12-29

The dashboard is the reviewer/control surface over assessment and remediation evidence. It does not execute Maven builds. Compatibility requests are validated and persisted by the API, then dispatched to central GitHub Actions; the hosted runner builds and executes the worker. A request with no selected dependency path is rejected before dispatch. The Graph Explorer retains omitted occurrences for diagnostics/remediation context, but selected-path traversal and compatibility eligibility must not treat omitted occurrences as effective dependencies. Candidate discovery is distinct from compatibility assessment and does not itself recommend an upgrade.