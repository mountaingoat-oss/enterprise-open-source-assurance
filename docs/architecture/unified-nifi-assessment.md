# Unified NiFi assessment

The EOSA Unified NiFi Assessment workflow is the single manual entry point for a complete source assessment.

Workflow: .github/workflows/eosa-unified-assessment.yml

## Execution model

1. Pin the requested NiFi ref to one immutable commit.
2. Run the complete Maven reactor dependency resolver and the source/SBOM security assessment in parallel, both against that exact commit.
3. Download both workflow artifacts in the parent run.
4. Fail closed unless the graph is schema 1.4, complete, has full module coverage, no failed modules, no unresolved internal reactor dependencies, and no integrity errors.
5. Verify that the source-assessment evidence and graph refer to the same NiFi commit.
6. Run vulnerability-to-module impact analysis against normalized OSV findings and selected dependency paths.
7. Publish one consolidated Markdown report and one downloadable artifact containing source evidence, graph evidence, impact JSON and impact Markdown.
8. Submit normalized findings to the existing dashboard only when its endpoint and token secrets are configured.

## Run it

In GitHub Actions, select EOSA Unified NiFi Assessment and choose Run workflow. The defaults assess mountaingoat-oss/nifi at main, with 20 graph batches and up to 20 concurrent resolver jobs.

The workflow pins the branch/tag to a commit before starting either assessment branch. The two reusable workflows receive that exact commit SHA.

## Reusable components

- maven-reactor-transitive-resolver.yml is an internal reusable component and remains covered by pull-request validation.
- nifi-assessment.yml is an internal reusable component.
- Neither component exposes a separate manual trigger; the unified workflow is the only manual assessment entry point.
- The unified workflow calls both reusable workflows in the same GitHub Actions run, so their artifacts can be consumed by the final impact/report job.

## Output

Download eosa-unified-nifi-assessment-<run-id>. It contains:

- unified-assessment.md — consolidated report.
- source-evidence/ — scanner outputs, normalized findings, SBOM, manifest and source assessment report.
- dependency-graph/ — complete schema 1.4 graph and resolver summary.
- vulnerability-impact/ — JSON and Markdown impact results.

## Safety and interpretation

- A graph that is partial, incomplete, malformed, from another source commit, or has unresolved reactor dependencies blocks impact analysis.
- Selected Maven paths show dependency presence, not vulnerable-code reachability or exploitability.
- A finding with no selected-path match is not automatically considered unaffected.
- The workflow does not automatically upgrade dependencies, create remediation PRs, approve risk, or deploy.
- The source assessment checks out target source but does not execute target build scripts or application code.
- The dashboard ingestion endpoint currently receives the normalized findings document. The complete impact report is retained in the unified artifact; dashboard schema expansion is a separate change.
