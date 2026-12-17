# Maven Dependency Graph Engine

## Purpose

The first remediation-engine milestone starts by resolving the Maven dependency graph for every module declared by the selected reactor POM. The graph preserves dependency edges and records which NiFi modules contain each resolved coordinate.

## Run locally

Run from the checked-out NiFi source root with a supported JDK and Maven installed:

```bash
python /path/to/eosa/scripts/maven_dependency_graph.py \
  --pom pom.xml \
  --output-dir eosa-dependency-graph
```

The collector streams Maven output and reports module start, completion, duration, and failures in the Actions log. After each module it writes `collection-progress.json` so completed work remains diagnosable if a later module fails or the job is cancelled. It writes one DOT file per Maven module plus `dependency-graph.json` after the full collection loop. A non-zero exit status means at least one module could not be collected. Partial output is retained for diagnosis but must not be treated as a complete graph.

## Resolution semantics

- The collector follows `<modules>` declarations recursively; it does not treat every nested POM as an independent module.
- It invokes the pinned Maven Dependency Plugin 3.8.1 for each discovered POM and requests verbose DOT output. Maven stdout/stderr is inherited by the collector and appears live in GitHub Actions.
- `collection-progress.json` is rewritten after every module with processed/collected/failed counts, the last processed POM, and per-module duration.
- Edges are retained as Maven emitted them. Nodes are deduplicated by their raw Maven coordinate string.
- `declared_in_modules` identifies module POMs whose resolved dependency tree contains a node.
- Each module is resolved independently so module ownership is explicit.

## Safety and limitations

The command invokes Maven to read the target project model and resolve dependency metadata. It does not invoke NiFi's compile, test, package, install, or deploy lifecycle and does not run application code. Maven extensions can nevertheless load during model construction. Execute untrusted repositories in an isolated, credential-free runner with no production secrets.

The output depends on Maven settings, mirrors, active profiles, properties, JDK, and command-line options. The first version uses the runner's default Maven settings and active profiles. The graph is a dependency-resolution artifact, not an applicability or exploitability verdict.

Do not proceed to remediation based on an incomplete graph. Any module collection failure must be visible to the workflow and block downstream automated changes.
