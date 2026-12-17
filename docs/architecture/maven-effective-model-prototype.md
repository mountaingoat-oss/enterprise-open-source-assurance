# Maven Effective-Model Resolver Prototype

## Purpose

This prototype tests whether EOSA can extract Maven's effective project model and direct dependency declarations without executing NiFi's application build lifecycle.

It invokes the pinned Maven Help Plugin goal `help:effective-pom` in non-recursive mode for a bounded sample of reactor POMs. It does not invoke `compile`, `test`, `package`, `install`, or `deploy`.

## Run

From an EOSA checkout:

```bash
python3 scripts/maven_effective_model_prototype.py \
  --pom /path/to/nifi/pom.xml \
  --output-dir effective-model-prototype \
  --max-modules 10
```

Use `--max-modules 0` only after validating the bounded sample.

## Output and interpretation

- `effective-model-graph.json`: effective project coordinates, direct dependency edges, and dependency-management records.
- Direct dependency records preserve scope, optionality, exclusions, type, and classifier.
- Dependency-management records preserve managed versions, scope, type, classifier, optionality, and imported-BOM markers. They are model constraints, not resolved dependency edges.
- `prototype-progress.json`: progress and module failures.
- Per-module effective POM XML files: raw Maven model evidence.

This is intentionally not called a complete dependency graph. It captures direct dependencies and dependency-management declarations from effective POMs, including imported BOM declarations and dependency exclusions. It marks direct dependencies that point to another selected reactor module. It does not yet resolve transitive artifacts, apply exclusions during traversal, or prove the complete runtime dependency closure.

## Acceptance criteria for this prototype

1. Parent POM inheritance and property interpolation are resolved by Maven.
2. Imported dependency management is reflected in dependency versions where Maven materializes them in the effective project dependencies.
3. Internal reactor module coordinates are recognized without installing NiFi artifacts.
4. No NiFi compile/test/package/install lifecycle is executed.
5. Any failed model resolution is explicit and results in an incomplete prototype.
6. The sample's coordinates and direct dependencies are compared with Maven's effective POM output.

## Next engineering step

Implement a Maven Resolver-based transitive resolution layer with a reactor-aware workspace reader. It must apply Maven version mediation, scopes, optional dependencies, exclusions, and imported BOM constraints. Validate its output against Maven's `dependency:tree` for a bounded set of modules. Do not claim transitive completeness from this prototype. The resolver must validate internal reactor artifacts and external transitive dependencies separately before it replaces the existing collector.

## Security

Maven model building can load POM extensions and contact remote repositories. Run untrusted source in an isolated, credential-free runner with no deployment secrets.
