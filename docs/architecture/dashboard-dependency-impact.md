# Dashboard Dependency Impact Integration

## Purpose

Attach the unified assessment's vulnerability-to-module impact evidence to the persistent finding register and display it in the existing EOSA dashboard.

## Data flow

1. The unified assessment runs the exact-version Maven impact analyzer using the complete dependency graph, normalized findings, and CycloneDX SBOM from one pinned NiFi source commit.
2. The workflow verifies that the impact report's graph source commit equals the assessment source commit.
3. The authenticated machine-ingestion envelope carries both `findings_document` and `impact_document`.
4. The dashboard API validates the graph provenance and passes the impact evidence to the finding register.
5. Each impact entry is correlated to the persistent finding identity (ecosystem, package name, package version, primary advisory).
6. The finding record stores the latest `dependency_impact` and an append-only `dependency_impact_history`.
7. The finding detail drawer displays resolution status, identity resolution, module matches, scopes, depths, and selected dependency paths.

## Provenance and safety

- The impact graph commit must exactly match the assessment source commit. Mismatched evidence is rejected.
- Impact evidence is attached only when its finding identity matches a finding in the same assessment.
- A `resolved_dependency_match` means the exact Maven dependency version is present on a selected module path. It does not prove vulnerable-code reachability or exploitability.
- Unmatched and non-Maven findings retain their explicit status and reason; the UI must not translate them into `not_applicable`.
- Omitted Maven dependency occurrences are excluded by the impact analyzer.
- Manual disposition and remediation state remain independent of scanner impact evidence.
- Existing manual file imports may omit impact evidence; prior impact history is preserved.

## Dashboard presentation

The finding list adds a Module impact column. The finding detail view displays:
- impact status;
- graph source commit;
- identity-resolution method;
- resolved Maven coordinate;
- affected module candidates and selected paths;
- unmatched reason when no exact module match is available.

The API returns these fields as part of each finding record, so the UI does not need a separate graph service call.

## Validation

Tests cover finding identity correlation, append-only impact history, source-commit mismatch rejection, machine ingestion, and UI payload availability through the dashboard API.
