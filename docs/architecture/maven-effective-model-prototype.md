# Maven Effective-Model Resolver

## Purpose

This stage extracts Maven's effective project model and preserves both direct
dependency declarations and the effective `dependencyManagement` section.
It invokes the pinned Maven Help Plugin goal `help:effective-pom` in
non-recursive mode for selected reactor POMs. It does not invoke
`compile`, `test`, `package`, `install`, or `deploy` lifecycle phases.

## Run

```bash
python3 scripts/maven_effective_model_prototype.py \
  --pom /path/to/nifi/pom.xml \
  --output-dir effective-model-prototype \
  --max-modules 10
```

Use `--max-modules 0` only after validating a representative sample.

## Output

- `effective-model-graph.json`: project coordinates, direct dependencies,
  dependency-management declarations, imported BOM declarations, exclusions,
  and links from direct dependencies to matching management declarations.
- `prototype-progress.json`: progress and module failures.
- Per-module effective POM XML files: raw Maven model evidence.

Dependency-management entries are deliberately retained as declarations,
not converted into dependency edges. An imported BOM is represented with
`type=pom`, `scope=import`, and `imported_bom=true`. Multiple matching
management entries are preserved rather than silently collapsed.

## What this proves—and what it does not

This stage proves that Maven can produce effective models for the selected
POMs and that EOSA can extract their direct declarations and management
metadata. It does **not** resolve transitive artifacts, apply full Maven
version mediation, or prove the complete runtime dependency closure.
A bounded sample is never labelled complete for the full reactor.

## Validation sequence

1. Validate parent inheritance, property interpolation, dependency management,
   imported BOMs, exclusions, and profiles on a representative sample.
2. Implement Maven Resolver collection with a reactor-aware workspace reader.
3. Compare resolved coordinates, scopes, and mediation against Maven's
   `dependency:tree` output for selected modules.
4. Test reactor-internal dependencies and external transitive dependencies
   separately before scaling to the full reactor.

## Security

Maven model building can load POM extensions and contact remote repositories.
Run untrusted source in an isolated, credential-free runner. Do not expose
deployment credentials to this workflow.
