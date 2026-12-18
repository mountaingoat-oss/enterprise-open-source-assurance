# Unknown-Version Maven Package Candidates

## Purpose

The OSV SBOM scan can report Maven packages with a valid group/artifact identity but no concrete version (for example, `pkg:maven/org.springframework/spring-web`). This occurs in the current NiFi evidence when Syft's Java POM cataloger cannot resolve a version from an individual source POM.

The package-candidate analysis correlates those group/artifact identities with the complete module-local Maven dependency graph. It returns the concrete versions and selected dependency paths found in NiFi modules.

## Critical interpretation

A package candidate is **not** a confirmed vulnerable dependency and must not be used to mark a finding applicable, not applicable, remediated, or accepted.

The current stage does not evaluate OSV affected-version ranges. It answers only:

- Does this Maven group/artifact occur on a selected path in a resolved NiFi module?
- Which concrete version(s) did Maven resolve?
- Which module and selected dependency path contain each candidate?

The next stage must compare each candidate version against the advisory's affected package and version ranges. Until that is implemented, all candidates remain unresolved for vulnerability applicability.

## Inputs and fail-closed behavior

- Full graph schema `1.4-reactor-transitive-batched-occurrences`.
- Normalized findings from `scripts/vulnerability_normalization.py`.
- The graph must be complete, with discovered = selected = resolved, zero failed modules, zero unresolved internal reactor dependencies, and no integrity errors.
- Module roots are identified by exact module G:A:V equality with a project-scoped node. Ambiguous or missing roots are reported and excluded.
- Only selected edge occurrences are traversed. Omitted occurrences are retained in the source graph but never establish a candidate path.
- Edge endpoints must exist in the module's node set.

## Run

```bash
python scripts/vulnerability_package_candidates.py \
  --graph path/to/transitive-dependency-graph.json \
  --findings path/to/vulnerability-findings.json \
  --output-dir vulnerability-package-candidates
```

Outputs:

- `vulnerability-package-candidates.json`: machine-readable candidates, versions, modules and selected paths.
- `vulnerability-package-candidates.md`: human-readable summary.

## Status semantics

- `package_present_version_unresolved`: one or more exact group/artifact candidates were found on selected paths, but the finding did not provide a concrete version. This is package-presence evidence only.
- `package_not_found_in_selected_resolved_graph`: no selected path was found for the group/artifact. This is not a not-affected verdict.
- `unmatchable_package_identity`: no unambiguous Maven group/artifact could be extracted.

Versioned findings are intentionally skipped by this stage and remain the responsibility of `vulnerability_impact.py`, which performs exact G:A:V matching.

## Safety boundary

Do not merge candidate findings into confirmed impacted findings. Do not update dashboard applicability from these candidates. Do not generate remediation PRs from candidate status alone.
