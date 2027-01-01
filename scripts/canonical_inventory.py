#!/usr/bin/env python3
"""Build an evidence-first canonical package inventory from Syft and Maven evidence.

The output is deterministic for a fixed assessment and fixed input artifacts.
Raw source observations are emitted first; validated observations are reconciled
into canonical package identities; Maven graph occurrences are then associated
with canonical packages without collapsing distinct paths.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit


SCHEMA_VERSION = "1.0"
PURL_RE = re.compile(r"^pkg:([a-z0-9.+-]+)/([^?#]+)(?:\?([^#]*))?(?:#(.*))?$", re.I)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def validate_purl(value: object) -> tuple[str | None, dict]:
    """Validate enough PURL structure for safe identity use; preserve raw spelling.

    We deliberately do not lowercase or otherwise rewrite PURLs: package URL
    qualifiers and subpath semantics can be identity-significant.
    """
    if not isinstance(value, str) or not value.strip():
        return None, {"status": "unresolved", "reason": "missing_purl"}
    raw = value.strip()
    match = PURL_RE.fullmatch(raw)
    if not match or any(ch.isspace() for ch in raw):
        return None, {"status": "unresolved", "reason": "invalid_purl_syntax"}
    purl_type, path, query, subpath = match.groups()
    segments = path.split("/")
    if not segments or not segments[-1]:
        return None, {"status": "unresolved", "reason": "missing_package_name"}
    try:
        decoded = [unquote(segment, errors="strict") for segment in segments]
        # PURL version is encoded after the final path segment's '@' delimiter.
        # It is not part of the package name.
        final_segment = decoded[-1]
        if "@" in final_segment:
            package_name, package_version = final_segment.rsplit("@", 1)
            if not package_name or not package_version:
                raise ValueError("invalid package name/version segment")
            decoded[-1] = package_name
        else:
            package_version = None
        if any(not part for part in decoded):
            raise ValueError("empty path segment")
        if query:
            for pair in query.split("&"):
                if not pair or "=" not in pair:
                    raise ValueError("invalid qualifier")
                key, val = pair.split("=", 1)
                if not key or not val:
                    raise ValueError("empty qualifier")
                unquote(key, errors="strict")
                unquote(val, errors="strict")
        if subpath is not None:
            unquote(subpath, errors="strict")
    except (UnicodeDecodeError, ValueError):
        return None, {"status": "unresolved", "reason": "invalid_purl_encoding"}
    return raw, {
        "status": "validated",
        "type": purl_type.lower(),
        "namespace": "/".join(decoded[:-1]) or None,
        "name": decoded[-1],
        "version": package_version,
    }


def maven_coordinate_to_purl(node: dict) -> tuple[str | None, dict]:
    """Convert resolver G:A:T:V[:scope] or G:A:T:classifier:V:scope nodes."""
    group = node.get("group_id")
    artifact = node.get("artifact_id")
    version = node.get("version")
    packaging = node.get("type") or "jar"
    classifier = node.get("classifier")
    if not all(isinstance(x, str) and x.strip() for x in (group, artifact, version)):
        return None, {"status": "unresolved", "reason": "incomplete_maven_coordinate"}
    qualifiers = {}
    # Maven type and classifier can affect artifact identity. Keep both in the PURL.
    if packaging and packaging != "jar":
        qualifiers["type"] = packaging
    if classifier:
        qualifiers["classifier"] = classifier
    suffix = ""
    if qualifiers:
        suffix = "?" + "&".join(
            f"{quote(k, safe='')}={quote(v, safe='')}"
            for k, v in sorted(qualifiers.items())
        )
    namespace = quote(group, safe=".")
    name = quote(artifact, safe="")
    purl = f"pkg:maven/{namespace}/{name}@{quote(version, safe='')}{suffix}"
    return purl, {"status": "derived", "coordinate": node.get("raw")}


def _observation(assessment_id: str, source: str, source_reference: str,
                 raw_identity: str | None, raw_version: str | None,
                 metadata: dict, ordinal: int, purl: str | None,
                 identity: dict) -> dict:
    seed = json.dumps(
        [assessment_id, source, source_reference, ordinal, raw_identity, raw_version],
        separators=(",", ":"), ensure_ascii=False,
    )
    observation_id = "obs-" + hashlib.sha256(seed.encode()).hexdigest()[:20]
    return {
        "observation_id": observation_id,
        "assessment_id": assessment_id,
        "package_id": None,
        "source": source,
        "source_reference": source_reference,
        "raw_identity": raw_identity,
        "raw_purl": purl,
        "raw_version": raw_version,
        "source_metadata": metadata,
        "reconciliation_status": "pending",
        "identity_status": identity.get("status", "unresolved"),
        "identity_reason": identity.get("reason"),
    }


def _syft_observations(sbom: dict, assessment_id: str, source_reference: str) -> list[dict]:
    found = []

    def walk(value, pointer=""):
        if isinstance(value, dict):
            if isinstance(value.get("purl"), str) or value.get("type") == "library":
                found.append((value, pointer))
            for key in ("components", "component"):
                child = value.get(key)
                if isinstance(child, list):
                    for index, item in enumerate(child):
                        walk(item, f"{pointer}/{key}/{index}")
                elif isinstance(child, dict):
                    walk(child, f"{pointer}/{key}")
    walk(sbom)
    observations = []
    for index, (component, pointer) in enumerate(found):
        purl = component.get("purl")
        canonical, identity = validate_purl(purl)
        observations.append(_observation(
            assessment_id, "syft", source_reference,
            str(purl) if purl else component.get("name"),
            component.get("version"),
            {"bom_ref": component.get("bom-ref"), "component_type": component.get("type"),
             "group": component.get("group"), "name": component.get("name"),
             "json_pointer": pointer},
            index, purl if isinstance(purl, str) else None, identity,
        ))
        observations[-1]["_identity_key"] = canonical
    return observations


def _maven_observations(graph: dict, assessment_id: str,
                        source_reference: str) -> tuple[list[dict], dict[str, list[dict]]]:
    observations = []
    coordinate_to_observation = {}
    # Graph nodes are globally deduplicated, while module_results retain per-module
    # node membership and all edge occurrences.
    nodes = graph.get("nodes", [])
    if not isinstance(nodes, list):
        raise ValueError("Maven graph nodes must be an array")
    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        purl, identity = maven_coordinate_to_purl(node)
        observation = _observation(
            assessment_id, "maven", source_reference,
            node.get("raw") or node.get("coordinate"), node.get("version"),
            {"group_id": node.get("group_id"), "artifact_id": node.get("artifact_id"),
             "type": node.get("type"), "classifier": node.get("classifier"),
             "scope": node.get("scope"), "declared_in_modules": node.get("declared_in_modules", []),
             "omitted_occurrences": node.get("omitted_occurrences", 0),
             "annotations": node.get("annotations", [])},
            index, purl, identity,
        )
        observation["_identity_key"] = purl
        observations.append(observation)
        coordinate_to_observation[str(node.get("raw") or node.get("coordinate"))] = observation
    return observations, coordinate_to_observation


def _osv_observations(document: dict, scanner: str, assessment_id: str,
                      source_reference: str) -> list[dict]:
    """Retain each OSV package/advisory observation without treating it as inventory."""
    if not isinstance(document, dict) or not isinstance(document.get("results"), list):
        return []
    found = []
    ordinal = 0
    for result_index, result in enumerate(document.get("results", [])):
        source = result.get("source") or {}
        for package_index, entry in enumerate(result.get("packages", [])):
            package = entry.get("package") or {}
            groups = entry.get("groups") or []
            vulnerabilities = entry.get("vulnerabilities") or []
            for group_index, group in enumerate(groups):
                ids = sorted(set(
                    [str(x) for field in ("ids", "aliases") for x in group.get(field, []) if x]
                ))
                matched = [v for v in vulnerabilities if set(ids).intersection(
                    set(str(x) for field in ("ids", "aliases") for x in v.get(field, []) if x)
                    | ({str(v["id"])} if v.get("id") else set())
                )]
                if not matched:
                    matched = [{}]
                for vulnerability in matched:
                    advisory_ids = sorted(set(ids + [
                        str(x) for field in ("ids", "aliases")
                        for x in vulnerability.get(field, []) if x
                    ]))
                    raw_purl = package.get("purl")
                    canonical, identity = validate_purl(raw_purl)
                    metadata = {
                        "scanner": scanner,
                        "source_path": source.get("path"),
                        "source_type": source.get("type"),
                        "package_ecosystem": package.get("ecosystem"),
                        "package_name": package.get("name"),
                        "package_version": package.get("version"),
                        "advisory_ids": advisory_ids,
                        "vulnerability_id": vulnerability.get("id"),
                        "severity": group.get("max_severity") or
                            (vulnerability.get("database_specific") or {}).get("severity"),
                        "summary": vulnerability.get("summary"),
                        "fixed_versions": sorted({
                            str(event["fixed"])
                            for affected in vulnerability.get("affected", [])
                            for version_range in affected.get("ranges", [])
                            for event in version_range.get("events", [])
                            if event.get("fixed")
                        }),
                        "affected_versions": sorted({
                            str(version)
                            for affected in vulnerability.get("affected", [])
                            for version in affected.get("versions", [])
                            if version
                        }),
                        "affected_ranges": [
                            {
                                "affected_package": affected.get("package") or {},
                                "type": version_range.get("type"),
                                "events": version_range.get("events", []),
                                "database_specific": version_range.get("database_specific", {}),
                            }
                            for affected in vulnerability.get("affected", [])
                            for version_range in affected.get("ranges", [])
                        ],
                        "references": sorted({
                            str(reference.get("url"))
                            for reference in vulnerability.get("references", [])
                            if reference.get("url")
                        }),
                        "result_index": result_index,
                        "package_index": package_index,
                        "group_index": group_index,
                    }
                    observation = _observation(
                        assessment_id, scanner, source_reference,
                        raw_purl or package.get("name"),
                        package.get("version"), metadata, ordinal,
                        canonical, identity if canonical else {
                            "status": "unresolved", "reason": "osv_purl_missing_or_invalid"
                        },
                    )
                    observation["source_metadata"] = metadata
                    observation["_identity_key"] = canonical
                    observation["_osv_fallback"] = {
                        "ecosystem": package.get("ecosystem"),
                        "name": package.get("name"),
                        "version": package.get("version"),
                    }
                    found.append(observation)
                    ordinal += 1
    return found


def build_inventory(sbom: dict, graph: dict, assessment_id: str,
                    source_commit: str, sbom_reference: str = "sbom.cdx.json",
                    graph_reference: str = "transitive-dependency-graph.json",
                    osv_source: dict | None = None, osv_sbom: dict | None = None,
                    osv_source_reference: str = "osv.json",
                    osv_sbom_reference: str = "osv-sbom.json") -> dict:
    if graph.get("source_commit") and graph["source_commit"] != source_commit:
        raise ValueError("Maven graph source_commit does not match the requested assessment commit")
    if graph.get("collection_status") != "complete":
        raise ValueError("Refusing to publish canonical inventory from an incomplete Maven graph")
    if graph.get("schema_version") != "1.4-reactor-transitive-batched-occurrences":
        raise ValueError("Unsupported Maven graph schema; expected 1.4 occurrence-preserving graph")
    if graph.get("modules_failed") != 0 or graph.get("integrity_errors"):
        raise ValueError("Maven graph contains failed modules or integrity errors")
    completeness = graph.get("resolution_completeness") or {}
    if completeness.get("unresolved_internal_reactor_dependency_count", 0):
        raise ValueError("Maven graph contains unresolved internal reactor dependencies")

    observations = _syft_observations(sbom, assessment_id, sbom_reference)
    maven_observations, coordinate_observations = _maven_observations(
        graph, assessment_id, graph_reference
    )
    observations.extend(maven_observations)
    observations.extend(_osv_observations(
        osv_source or {}, "osv-source", assessment_id, osv_source_reference
    ))
    observations.extend(_osv_observations(
        osv_sbom or {}, "osv-sbom", assessment_id, osv_sbom_reference
    ))

    # Canonical identity is the validated PURL string. No fuzzy matching and no
    # name/version-only merge: ambiguous identities remain unlinked observations.
    by_identity: dict[str, list[dict]] = {}
    osv_observations = []
    inventory_observations = []
    for observation in observations:
        key = observation.pop("_identity_key", None)
        if observation["source"] in {"syft", "maven"}:
            inventory_observations.append(observation)
            if key:
                by_identity.setdefault(key, []).append(observation)
        else:
            observation["_identity_key"] = key
            osv_observations.append(observation)
    # Keep each observation exactly once in the final collection. OSV records
    # are appended only after they have been reconciled to canonical packages.
    observations = inventory_observations

    packages = []
    identity_to_package = {}
    for purl in sorted(by_identity):
        records = by_identity[purl]
        parsed = validate_purl(purl)[1]
        seed = f"{assessment_id}\0{purl}"
        package_id = "pkg-" + hashlib.sha256(seed.encode()).hexdigest()[:20]
        package = {
            "package_id": package_id,
            "assessment_id": assessment_id,
            "purl": purl,
            "ecosystem": parsed.get("type"),
            "namespace": parsed.get("namespace"),
            "name": parsed.get("name"),
            "version": parsed.get("version"),
            "qualifiers": {},
            # The current evidence sources do not provide one reliable common
            # package-kind taxonomy. Preserve type evidence rather than labeling
            # every Maven reactor node or POM as a library.
            "package_type": "unknown",
            "package_type_evidence": sorted({
                str((record.get("source_metadata") or {}).get("type"))
                for record in records
                if (record.get("source_metadata") or {}).get("type")
            }),
            "identity_status": "validated",
        }
        # PURL version is part of the path before query/fragment.
        path_part = purl[4:].split("#", 1)[0].split("?", 1)[0]
        if "@" in path_part:
            package["version"] = unquote(path_part.rsplit("@", 1)[1])
        if "?" in purl:
            query = purl.split("?", 1)[1].split("#", 1)[0]
            for pair in query.split("&"):
                if "=" in pair:
                    key, value = pair.split("=", 1)
                    package["qualifiers"][unquote(key)] = unquote(value)
        packages.append(package)
        identity_to_package[purl] = package_id
        for observation in records:
            observation["package_id"] = package_id
            observation["reconciliation_status"] = "matched"

    # OSV observations enrich existing inventory identities; they never create
    # canonical packages. Match validated PURLs first, then an exact unique
    # ecosystem/name/version tuple when OSV did not supply a PURL.
    package_by_purl = {package["purl"]: package for package in packages}
    for observation in osv_observations:
        purl = observation.pop("_identity_key", None)
        if purl and purl in package_by_purl:
            observation["package_id"] = package_by_purl[purl]["package_id"]
            observation["reconciliation_status"] = "matched"
            observation["identity_match_method"] = "exact_purl"
            observations.append(observation)
            continue
        fallback = observation.pop("_osv_fallback", {})
        fallback_name = str(fallback.get("name") or "")
        candidates = [
            package for package in packages
            if (package.get("version") or "") == (fallback.get("version") or "")
            and fallback_name in {
                str(package.get("name") or ""),
                f"{package.get('namespace') or ''}:{package.get('name') or ''}",
                f"{package.get('namespace') or ''}/{package.get('name') or ''}",
            }
            and (package.get("ecosystem") or "").lower() ==
                str(fallback.get("ecosystem") or "").lower()
        ]
        if len(candidates) == 1:
            observation["package_id"] = candidates[0]["package_id"]
            observation["reconciliation_status"] = "matched"
            observation["identity_match_method"] = "exact_unique_ecosystem_name_version"
        elif len(candidates) > 1:
            observation["reconciliation_status"] = "ambiguous"
            observation["identity_reason"] = "multiple_exact_package_candidates"
        observations.append(observation)

    # Source observations that could not be identified are retained, never guessed.
    for observation in observations:
        observation.pop("_osv_fallback", None)
        observation.pop("_identity_key", None)
        if observation["package_id"] is None:
            observation["reconciliation_status"] = (
                "ambiguous" if observation.get("identity_reason") == "ambiguous"
                else "unmatched"
            )

    associations = []
    association_keys = set()
    for module_result in graph.get("module_results", []):
        module = module_result.get("module")
        selector = module_result.get("module_selector")
        if not module or not selector:
            continue
        # Preserve every node occurrence in each module, including omitted metadata.
        for node in module_result.get("nodes", []):
            coordinate = node.get("coordinate")
            observation = coordinate_observations.get(str(coordinate))
            if not observation or not observation.get("package_id"):
                continue
            package_id = observation["package_id"]
            for occurrence_index, edge in enumerate(module_result.get("edges", [])):
                if edge.get("to") != coordinate:
                    continue
                key = (package_id, selector, occurrence_index, edge.get("resolution_status", "selected"))
                if key in association_keys:
                    continue
                association_keys.add(key)
                associations.append({
                    "association_id": "assoc-" + hashlib.sha256(
                        json.dumps(key, separators=(",", ":")).encode()
                    ).hexdigest()[:20],
                    "assessment_id": assessment_id,
                    "package_id": package_id,
                    "module_selector": selector,
                    "module_coordinate": module,
                    "dependency_scope": node.get("scope"),
                    "dependency_type": node.get("type"),
                    "dependency_depth": None,
                    "resolution_status": edge.get("resolution_status", "selected"),
                    "graph_assessment_id": assessment_id,
                    "dependency_path_reference": f"{selector}#{occurrence_index}",
                    "edge_from": edge.get("from"),
                    "edge_to": edge.get("to"),
                    "occurrence_index": edge.get("occurrence_index", occurrence_index),
                    "omission_reason": edge.get("omission_reason"),
                })
        # Root/module node has no incoming edge; retain module membership too.
        for node in module_result.get("nodes", []):
            coordinate = node.get("coordinate")
            observation = coordinate_observations.get(str(coordinate))
            if not observation or not observation.get("package_id"):
                continue
            if not any(edge.get("to") == coordinate for edge in module_result.get("edges", [])):
                package_id = observation["package_id"]
                key = (package_id, selector, -1, "root")
                if key not in association_keys:
                    association_keys.add(key)
                    associations.append({
                        "association_id": "assoc-" + hashlib.sha256(
                            json.dumps(key, separators=(",", ":")).encode()
                        ).hexdigest()[:20],
                        "assessment_id": assessment_id, "package_id": package_id,
                        "module_selector": selector, "module_coordinate": module,
                        "dependency_scope": node.get("scope"), "dependency_type": node.get("type"),
                        "dependency_depth": 0, "resolution_status": "root",
                        "graph_assessment_id": assessment_id,
                        "dependency_path_reference": f"{selector}#root",
                        "edge_from": None, "edge_to": coordinate,
                        "occurrence_index": None, "omission_reason": None,
                    })

    # Classify dependency exposure from occurrence-preserving Maven associations.
    # Omitted-only versions remain in inventory for auditability but are not active
    # dependency exposure. A package with at least one selected/root occurrence is
    # active even when another module also records an omitted occurrence.
    associations_by_package = {}
    for association in associations:
        associations_by_package.setdefault(association["package_id"], []).append(association)
    for package in packages:
        occurrences = associations_by_package.get(package["package_id"], [])
        resolved = [item for item in occurrences if item.get("resolution_status") in {"selected", "root"}]
        omitted = [item for item in occurrences if item.get("resolution_status") == "omitted"]
        package["dependency_presence"] = "resolved" if resolved else "omitted_only" if omitted else "inventory_only"
        package["active_dependency"] = bool(resolved)
        package["exposure_status"] = (
            "active" if resolved else "omitted_dependency" if omitted else "inventory_only"
        )
        package["resolved_modules"] = sorted({item["module_selector"] for item in resolved})
        package["omitted_modules"] = sorted({item["module_selector"] for item in omitted})
        package["dependency_scopes"] = sorted({str(item.get("dependency_scope")) for item in occurrences if item.get("dependency_scope")})
        package["dependency_resolution_evidence"] = {
            "resolved_occurrences": len(resolved),
            "omitted_occurrences": len(omitted),
            "occurrence_count": len(occurrences),
        }

    observations.sort(key=lambda item: item["observation_id"])
    packages.sort(key=lambda item: item["package_id"])
    associations.sort(key=lambda item: item["association_id"])
    summary = {
        "observations": len(observations),
        "syft_observations": sum(item["source"] == "syft" for item in observations),
        "maven_observations": sum(item["source"] == "maven" for item in observations),
        "osv_source_observations": sum(item["source"] == "osv-source" for item in observations),
        "osv_sbom_observations": sum(item["source"] == "osv-sbom" for item in observations),
        "canonical_packages": len(packages),
        "active_dependencies": sum(item["active_dependency"] for item in packages),
        "omitted_only_dependencies": sum(item["dependency_presence"] == "omitted_only" for item in packages),
        "inventory_only_packages": sum(item["dependency_presence"] == "inventory_only" for item in packages),
        "matched_observations": sum(item["reconciliation_status"] == "matched" for item in observations),
        "unmatched_observations": sum(item["reconciliation_status"] == "unmatched" for item in observations),
        "ambiguous_observations": sum(item["reconciliation_status"] == "ambiguous" for item in observations),
        "module_associations": len(associations),
    }
    inventory = {
        "schema_version": SCHEMA_VERSION,
        "assessment_id": assessment_id,
        "source_commit": source_commit,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generation": {
            "engine": "eosa-canonical-inventory",
            "engine_version": SCHEMA_VERSION,
            "status": "complete",
            "source_artifacts": {
                "syft_sbom": {"reference": sbom_reference, "sha256": None},
                "maven_graph": {"reference": graph_reference, "sha256": None},
                "osv_source": {"reference": osv_source_reference, "sha256": None},
                "osv_sbom": {"reference": osv_sbom_reference, "sha256": None},
            },
            "maven_graph_schema_version": graph.get("schema_version"),
            "maven_graph_sha256": graph.get("graph_sha256"),
        },
        "summary": summary,
        "package_observations": observations,
        "canonical_packages": packages,
        "package_module_associations": associations,
    }
    return inventory


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--graph", required=True)
    parser.add_argument("--assessment-id", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--osv-source")
    parser.add_argument("--osv-sbom")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        sbom_path, graph_path, output = Path(args.sbom), Path(args.graph), Path(args.output)
        inventory = build_inventory(
            _load(sbom_path), _load(graph_path), args.assessment_id, args.source_commit,
            sbom_path.name, graph_path.name,
            _load(Path(args.osv_source)) if args.osv_source else None,
            _load(Path(args.osv_sbom)) if args.osv_sbom else None,
            Path(args.osv_source).name if args.osv_source else "not-collected",
            Path(args.osv_sbom).name if args.osv_sbom else "not-collected",
        )
        inventory["generation"]["source_artifacts"]["syft_sbom"]["sha256"] = _sha256(sbom_path)
        inventory["generation"]["source_artifacts"]["maven_graph"]["sha256"] = _sha256(graph_path)
        if args.osv_source:
            inventory["generation"]["source_artifacts"]["osv_source"]["sha256"] = _sha256(Path(args.osv_source))
        if args.osv_sbom:
            inventory["generation"]["source_artifacts"]["osv_sbom"]["sha256"] = _sha256(Path(args.osv_sbom))
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(inventory["summary"], indent=2))
        return 0
    except Exception as exc:
        print(f"Canonical inventory generation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
