#!/usr/bin/env python3
"""Adapt the active batched Maven graph to EOSA's normalized graph contract."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

try:
    from scripts.canonical_inventory import maven_coordinate_to_purl
except ImportError:
    from canonical_inventory import maven_coordinate_to_purl


def stable_id(prefix: str, value: str) -> str:
    return prefix + "-" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def parse_coordinate(raw: str) -> dict:
    parts = raw.split(":")
    result = {"raw": raw, "group_id": None, "artifact_id": None,
              "type": None, "classifier": None, "version": None, "scope": None}
    if len(parts) >= 4:
        result["group_id"], result["artifact_id"], result["type"] = parts[:3]
    if len(parts) == 4:
        result["version"] = parts[3]  # Maven module root: G:A:T:V
    elif len(parts) == 5:
        result["version"], result["scope"] = parts[3:5]
    elif len(parts) >= 6:
        result["classifier"], result["version"], result["scope"] = parts[3:6]
    return result


def normalized_scope(scope: str | None) -> str:
    return {
        "compile": "production",
        "runtime": "production",
        "test": "test",
        "provided": "provided",
        "system": "provided",
        "import": "build",
    }.get((scope or "").lower(), "unknown")


def module_root_id(module_result: dict, node_ids: dict[str, str]) -> str:
    gav = str(module_result.get("module") or "").split(":")
    candidates = []
    for item in module_result.get("nodes", []):
        raw = str(item.get("coordinate") or "")
        parsed = parse_coordinate(raw)
        if (len(gav) == 3 and parsed["group_id"] == gav[0]
                and parsed["artifact_id"] == gav[1]
                and parsed["version"] == gav[2]
                and parsed["scope"] is None):
            candidates.append(raw)
    if len(candidates) != 1:
        raise ValueError(
            f"Expected exactly one Maven root node for module "
            f"{module_result.get('module')!r}; found {candidates}"
        )
    return node_ids[candidates[0]]


def normalize_graph(graph: dict, inventory: dict, assessment_id: str,
                    source_repository: str, source_commit: str,
                    product: str) -> dict:
    if graph.get("schema_version") != "1.4-reactor-transitive-batched-occurrences":
        raise ValueError("Unsupported Maven graph schema; expected active batched schema 1.4")
    if graph.get("source_commit") != source_commit:
        raise ValueError("Maven graph source commit does not match requested source commit")
    if inventory.get("assessment_id") != assessment_id:
        raise ValueError("Canonical inventory assessment_id does not match")
    if inventory.get("source_commit") != source_commit:
        raise ValueError("Canonical inventory source_commit does not match")
    if graph.get("collection_status") != "complete":
        raise ValueError("Refusing to normalize an incomplete Maven graph")
    if graph.get("modules_failed") != 0 or graph.get("integrity_errors"):
        raise ValueError("Maven graph contains module failures or integrity errors")
    completeness = graph.get("resolution_completeness") or {}
    if completeness.get("unresolved_internal_reactor_dependency_count", 0):
        raise ValueError("Maven graph contains unresolved internal reactor dependencies")

    package_ids = {
        item.get("purl"): item.get("package_id")
        for item in inventory.get("canonical_packages", [])
        if item.get("purl") and item.get("package_id")
    }
    raw_nodes = {}
    for node in graph.get("nodes", []):
        raw = str(node.get("raw") or node.get("coordinate") or "")
        if raw:
            raw_nodes[raw] = node
    for module_result in graph.get("module_results", []):
        for node in module_result.get("nodes", []):
            raw = str(node.get("coordinate") or "")
            if raw:
                raw_nodes.setdefault(raw, parse_coordinate(raw))

    node_ids = {raw: stable_id("mvn", raw) for raw in sorted(raw_nodes)}
    module_results = graph.get("module_results", [])
    modules = []
    module_by_selector = {}
    for result in module_results:
        selector = str(result.get("module_selector") or "")
        if not selector:
            raise ValueError("Maven module result is missing module_selector")
        root_id = module_root_id(result, node_ids)
        module_path = "" if selector == "." else selector
        module = {
            "module_id": stable_id("module", selector),
            "module_name": str(result.get("module") or selector),
            "module_version": str(result.get("module") or "").split(":")[-1] or None,
            "module_path": module_path or ".",
            "root_node_ids": [root_id],
            "source_files": [f"{module_path + '/' if module_path else ''}pom.xml"],
            "collection_status": "complete",
        }
        modules.append(module)
        module_by_selector[selector] = module

    nodes = []
    unresolved_count = 0
    for raw in sorted(raw_nodes):
        parsed = parse_coordinate(raw)
        purl, identity = maven_coordinate_to_purl(parsed)
        resolved = bool(purl and parsed.get("version"))
        if not resolved:
            unresolved_count += 1
        declared = raw_nodes[raw].get("declared_in_modules", [])
        source_files = sorted({
            f"{'' if selector == '.' else selector + '/'}pom.xml"
            for selector in declared if selector in module_by_selector
        })
        if not source_files:
            source_files = ["pom.xml"]
        nodes.append({
            "node_id": node_ids[raw],
            "identity_status": "resolved" if resolved else "unresolved",
            "package_name": parsed.get("artifact_id") or raw,
            "version": parsed.get("version"),
            "purl": purl if resolved else None,
            "canonical_package_id": package_ids.get(purl) if purl else None,
            "package_manager": "maven",
            "source_evidence": [{
                "file": source_file,
                "evidence_type": "manifest",
                "locator": raw,
            } for source_file in source_files],
            "attributes": {
                "group_id": parsed.get("group_id"),
                "type": parsed.get("type"),
                "classifier": parsed.get("classifier"),
                "scope": parsed.get("scope"),
                "declared_in_modules": sorted(declared),
                "omitted_occurrences": raw_nodes[raw].get("omitted_occurrences", 0),
                "annotations": raw_nodes[raw].get("annotations", []),
                "canonical_reconciliation": (
                    "matched" if package_ids.get(purl) else
                    "unmatched" if purl else "unresolved"
                ),
            },
        })

    edges = []
    for result in module_results:
        selector = str(result["module_selector"])
        source_file = f"{'' if selector == '.' else selector + '/'}pom.xml"
        for index, edge in enumerate(result.get("edges", [])):
            source, target = edge.get("from"), edge.get("to")
            if source not in node_ids or target not in node_ids:
                raise ValueError(f"Maven edge endpoint missing from node set: {source!r} -> {target!r}")
            target_info = parse_coordinate(str(target))
            status = edge.get("resolution_status", "selected")
            edges.append({
                "edge_id": stable_id("edge", f"{selector}\0{index}\0{source}\0{target}\0{status}"),
                "from_node_id": node_ids[source],
                "to_node_id": node_ids[target],
                "relationship": "depends_on",
                "scope": normalized_scope(target_info.get("scope")),
                "resolution_status": status if status in {"selected", "omitted"} else "unknown",
                "requested_version": None,
                "resolved_version": target_info.get("version"),
                "source_evidence": [{
                    "file": source_file,
                    "evidence_type": "resolver_output",
                    "locator": f"{selector}#{edge.get('occurrence_index', index)}",
                }],
                "attributes": {
                    "module_selector": selector,
                    "omission_reason": edge.get("omission_reason"),
                    "annotations": edge.get("annotations", []),
                    "occurrence_index": edge.get("occurrence_index", index),
                },
            })

    unresolved_edges = sum(
        edge["resolution_status"] == "unresolved" for edge in edges
    )
    return {
        "schema_version": "1.0",
        "assessment_id": assessment_id,
        "source_repository": source_repository,
        "source_commit": source_commit,
        "product": product,
        "collector": {"name": "eosa-maven-batched-resolver", "version": "1.4"},
        "ecosystem": "maven",
        "collection_status": "complete",
        "completeness": {
            "modules_discovered": graph.get("modules_discovered", len(modules)),
            "modules_collected": len(modules),
            "modules_failed": 0,
            "nodes_collected": len(nodes),
            "edges_collected": len(edges),
            "unresolved_identities": unresolved_count,
            "unresolved_edges": unresolved_edges,
            "coverage_notes": [
                "Adapted from the active occurrence-preserving batched Maven resolver.",
                "Selected and omitted edge occurrences are preserved separately.",
                "Dependency graph nodes are reconciled to canonical packages by exact PURL only.",
                "Maven dependency scope is retained on each edge where emitted by Maven.",
            ],
        },
        "collected_at": graph.get("generated_at"),
        "modules": modules,
        "nodes": nodes,
        "edges": edges,
        "warnings": [
            "Dependency presence does not establish code reachability or exploitability.",
            "A null canonical_package_id means exact PURL reconciliation did not find a canonical inventory package.",
        ],
        "errors": [],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph", required=True)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--assessment-id", required=True)
    parser.add_argument("--source-repository", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--product", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        graph = json.loads(Path(args.graph).read_text(encoding="utf-8"))
        inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
        normalized = normalize_graph(
            graph, inventory, args.assessment_id, args.source_repository,
            args.source_commit, args.product,
        )
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(normalized, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        print(json.dumps({
            "ecosystem": normalized["ecosystem"],
            "modules": len(normalized["modules"]),
            "nodes": len(normalized["nodes"]),
            "edges": len(normalized["edges"]),
            "unresolved_identities": normalized["completeness"]["unresolved_identities"],
            "canonical_matches": sum(bool(n["canonical_package_id"]) for n in normalized["nodes"]),
            "output": str(output),
        }, indent=2))
        return 0
    except Exception as exc:
        print(f"Normalized Maven graph generation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
