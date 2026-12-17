# Maven Reactor Transitive Resolver Prototype

## Goal

Resolve a selected NiFi module's complete Maven dependency tree while Maven is
running in the context of the root NiFi reactor. This prototype is intended to
test whether reactor workspace resolution avoids the missing internal SNAPSHOT
artifacts that affected the earlier per-POM collector.

## How it works

For each selected module, EOSA invokes the pinned Maven Dependency Plugin
3.8.1 from the root reactor POM and selects the module with Maven's `-pl`
project selector. Maven Dependency Plugin uses Maven Resolver for dependency
resolution. The root reactor model is loaded for each invocation so Maven can
make reactor project metadata available to its workspace reader.

The workflow does not run NiFi `compile`, `test`, `package`, `install`,
or `deploy` lifecycle phases. It does not install NiFi reactor artifacts into
the local Maven repository.

## Run

From the NiFi source root:

```bash
python3 /path/to/eosa/scripts/maven_transitive_resolver.py \
  --pom pom.xml \
  --output-dir transitive-dependency-graph \
  --max-modules 10
```

Use `--max-modules 0` only after the sample demonstrates reliable reactor
resolution and reasonable execution time.

## Evidence

The output contains:
- one verbose DOT dependency tree per selected module;
- normalized graph nodes and edges;
- module ownership for each resolved node;
- per-module progress and failures;
- a SHA-256 digest of the normalized graph.

A partial sample is always labelled `incomplete`. Any module failure is
recorded and produces a non-zero process exit code. Downstream vulnerability
assessment must reject incomplete graph evidence.

## Validation requirements

1. Run a representative sample including a module that depends on another
   NiFi reactor module and one with external transitive dependencies.
2. Confirm the internal reactor dependency resolves without a prior
   `mvn install`.
3. Compare each selected module's resolved coordinates and edges with an
   independently run Maven `dependency:tree` invocation.
4. Inspect scopes, optional dependencies, exclusions, classifiers and
   conflict mediation in the emitted verbose tree.
5. Only after these checks pass, expand the sample to the complete reactor.

## Important distinction

This is a Maven Resolver-backed prototype using Maven Dependency Plugin; it is
not a standalone custom Maven Resolver implementation. It is the safer next
experiment because Maven owns effective model building, mediation and
resolution semantics. If reactor workspace resolution proves insufficient,
the next step is a dedicated Java resolver with an explicit reactor
`WorkspaceReader`, not a return to running the full NiFi install lifecycle.

## Security and limitations

Maven model building may load POM extensions and contact remote repositories.
Run against untrusted source in an isolated credential-free runner. Profiles,
settings, mirrors, JDK, Maven version and command-line options affect results.
A resolved dependency graph does not prove vulnerable code is reachable or
exploitable.
