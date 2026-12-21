# EOSA Pipeline: Current Repository Mapping

This document maps the current implementation to the agreed assessment pipeline. It describes the repository as it exists on `main` and the target responsibilities.

## Stage mapping

| Planned stage | Current implementation | Current state |
|---|---|---|
| 0. Assessment context | `.github/workflows/eosa-unified-assessment.yml`: `resolve-source`; run ID and source commit passed to later jobs | Implemented in workflow; context is not yet a first-class persisted entity |
| 1A. Syft evidence | `stage-1a-sbom` job; writes `sbom-evidence/sbom.cdx.json` | Implemented |
| 1B. Maven dependency evidence | `.github/workflows/maven-reactor-transitive-resolver.yml`; `scripts/maven_resolver_batch_manifest.py`, `scripts/maven_transitive_resolver.py`, `scripts/merge_maven_transitive_graphs.py` | Implemented with batched module resolution |
| 2. Canonical inventory | `scripts/canonical_inventory.py` | Implemented for validated PURL identities; source observations and module associations are retained |
| 2. Dependency graph | Maven graph artifact `transitive-dependency-graph.json`; dashboard graph ingestion in `dashboard/app.py` | Implemented as a separate graph artifact and graph persistence path |
| 3. Vulnerability intelligence | Unified workflow generates a CycloneDX document from canonical packages and invokes OSV-Scanner; scanner observations are reconciled by `canonical_inventory.py` | Existing implementation; direct OSV API enrichment and per-package query accounting are not yet implemented |
| 4. Version applicability | `scripts/vulnerability_matching.py` | Package/advisory matching exists; current result uses `version_status=unknown` and `applicability_status=not_assessed`. This change adds a Maven version-range evaluator. |
| 5. Dependency-path analysis | Maven graph plus existing dashboard graph/module-impact functionality in `dashboard/app.py` | Graph and impact foundations exist; integration with version applicability results remains to be completed |
| 6. Evidence and publication | Unified workflow artifact; dashboard API routes in `dashboard/app.py` | Implemented using JSON documents and separate graph snapshots; persistence contract will evolve with the assessment schema |

## Current dashboard persistence

The dashboard creates its schema at application startup in `dashboard/app.py` using SQLAlchemy `text()` statements. There is no separate migration directory or standalone schema file in the current implementation.

| Current table | Current responsibility |
|---|---|
| `register_state` | Finding/remediation register document |
| `register_metadata` | Register metadata and assessment history |
| `finding_records` | Indexed finding records with JSONB documents |
| `assessment_evidence` | One evidence JSON document per assessment |
| `assessment_inventory` | Whole canonical inventory and vulnerability assessment JSON documents per assessment |
| `graph_snapshots` | Whole dependency graph document and aggregate counts |
| `graph_upload_chunks` | Staged graph upload chunks |
| `graph_module_snapshots` | Module-level graph snapshots |

The current model is therefore a hybrid: assessment inventory and evidence are stored as JSON documents; findings have indexed columns plus JSONB; graph snapshots are stored separately.

The chunked inventory persistence work in PR #96 adds staging tables and record-level inventory rows on its branch. Those changes are not part of the current `main` schema and are not assumed by this document.

## Existing implementation files

- `.github/workflows/eosa-unified-assessment.yml`: assessment orchestration, evidence assembly and API publication.
- `.github/workflows/maven-reactor-transitive-resolver.yml`: parallel Maven resolution and graph aggregation.
- `scripts/canonical_inventory.py`: Syft/Maven identity reconciliation, package observations and module associations.
- `scripts/vulnerability_matching.py`: OSV observation grouping into package/advisory findings.
- `dashboard/app.py`: API routes, runtime DDL, inventory/evidence persistence, graph persistence and dashboard reads.
- `tests/test_canonical_inventory.py`, `tests/test_vulnerability_matching.py`, `tests/test_dashboard_api.py`: current regression coverage.

## Target implementation sequence

1. Preserve and validate the existing Syft and Maven evidence collection.
2. Strengthen canonical inventory reconciliation and completeness accounting.
3. Replace the OSV-Scanner dependency with direct OSV API enrichment, retaining a processing outcome for every canonical package.
4. Evaluate each returned package/advisory pair using an ecosystem-specific applicability evaluator. Maven is the first adapter.
5. Connect version assessments to dependency paths and module impact.
6. Version the evidence contract and evolve persistence/API ingestion to retain normalized assessment records and history.
