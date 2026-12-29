# Maven Reactor Transitive Resolver — normalization and completeness

## Why this increment exists

The first 10-module run succeeded as a workflow, but inspection of its artifact
showed Maven DOT labels such as:

- `(org.junit.jupiter:junit-jupiter-api:jar:6.1.3:test - omitted for duplicate)`
- `org.slf4j:slf4j-api:jar:2.0.20:compile (version managed from 1.7.36)`

The previous parser treated these explanatory annotations as coordinate data.
That corrupted group IDs and scopes and made the graph unsuitable for matching.

The run also emitted missing-POM warnings for NiFi SNAPSHOT dependencies. A
successful dependency:tree goal did not mean those internal dependencies had
been resolved.

## Changes

The resolver now:

1. Normalizes DOT labels into canonical Maven coordinates.
2. Preserves mediation/omission explanations separately from coordinates.
3. Counts omitted duplicate occurrences without turning them into distinct
   malformed components.
4. Captures Maven output and identifies missing-POM warnings.
5. Compares missing POM coordinates against the declared NiFi reactor modules.
6. Records unresolved internal reactor dependencies explicitly.
7. Marks graph evidence incomplete when the sample is bounded, a module fails,
   or an internal reactor POM is reported missing.
8. Returns a non-zero exit code when internal reactor dependencies are
   explicitly reported unresolved.

## Run and evidence

Run the workflow with a bounded sample first. Inspect:

- `transitive-dependency-graph.json`
- `resolver-progress.json`
- per-module DOT files

The graph exposes `resolution_completeness` and
`unresolved_internal_reactor_dependencies`. Missing external POMs are
reported in each module result but are not misclassified as internal reactor
failures.

## Validation boundaries

This is warning-based detection, not a proof of completeness. Maven may omit
information without emitting the exact missing-POM warning pattern, and
absence of warnings must not be interpreted as proof that all internal
artifacts resolved.

The next validation run must select modules known to depend on other NiFi
reactor modules. Confirm their internal dependencies are present in the
resolved dependency tree without a prior `mvn install`. Compare selected
results with an independent Maven invocation. Do not run vulnerability
correlation against the graph until that validation succeeds.

A full 720-module collection is not the next step. First establish correctness
on a small, deliberately chosen set of modules with internal and external
transitive dependencies.


## Current downstream use — 2026-12-29

The normalized Maven resolver evidence feeds canonical inventory, module association and dependency graph processing. For remediation validation, do not use the assessment graph as a substitute for the effective Maven before/after baseline: the worker captures a fresh pre-edit effective tree and compares it with the post-edit candidate tree for the selected module. Occurrence enumeration and omitted/conflicting paths remain separate evidence. Selected-module build/test scope and the remaining all-associated-module coverage gap are recorded in `compatibility-validation-v1.md`.