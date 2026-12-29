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

The GitHub Actions workflow first runs a credential-free, test-skipped Maven `install` across the NiFi reactor. This places NiFi reactor SNAPSHOT artifacts in the runner-local Maven repository. The collector then runs each discovered POM with Maven non-recursive mode (`-N`), preventing an aggregator POM invocation from unexpectedly executing the entire reactor again. The collector streams Maven output and reports module start, completion, duration, and failures in the Actions log. After each module it writes `collection-progress.json` so completed work remains diagnosable if a later module fails or the job is cancelled. It writes one DOT file per Maven module plus `dependency-graph.json` after the full collection loop. A non-zero exit status means at least one module could not be collected. Partial output is retained for diagnosis but must not be treated as a complete graph.

## Resolution semantics

- The collector follows `<modules>` declarations recursively; it does not treat every nested POM as an independent module.
- It invokes the pinned Maven Dependency Plugin 3.8.1 for each discovered POM in non-recursive mode (`-N`) and requests verbose DOT output. The workflow installs reactor artifacts first so internal NiFi SNAPSHOT dependencies resolve from the local Maven repository rather than a remote snapshot repository. Maven stdout/stderr is inherited by the collector and appears live in GitHub Actions.
- `collection-progress.json` is rewritten after every module with processed/collected/failed counts, the last processed POM, and per-module duration.
- Edges are retained as Maven emitted them. Nodes are deduplicated by their raw Maven coordinate string.
- `declared_in_modules` identifies module POMs whose resolved dependency tree contains a node.
- Each module is resolved independently so module ownership is explicit.

## Safety and limitations

The workflow invokes NiFi's install lifecycle with tests skipped to populate the local Maven repository with reactor artifacts. This executes Maven build plugins and may compile/package project code; it must run only in an isolated, credential-free runner with no production secrets. The subsequent per-module graph commands do not run the compile/test/package/install/deploy lifecycle. Maven extensions can also load during model construction.

The output depends on Maven settings, mirrors, active profiles, properties, JDK, and command-line options. The first version uses the runner's default Maven settings and active profiles. The graph is a dependency-resolution artifact, not an applicability or exploitability verdict.

Do not proceed to remediation based on an incomplete graph. Any module collection failure must be visible to the workflow and block downstream automated changes.


## Current integration status — 2026-12-29

This collector is part of the broader unified assessment architecture, but its outputs must be interpreted alongside canonical inventory and the normalized dependency graph. Occurrence-level selected/omitted resolution status is essential: inventory presence or a raw declared version is not proof of effective Maven resolution. For remediation, the worker now captures equivalent pre-edit and post-edit effective Maven dependency trees for the selected module using root-reactor `-pl <module> -am`; this is distinct from the assessment graph, which preserves inventory and occurrence evidence. Current execution does not independently build/test every canonical module association.