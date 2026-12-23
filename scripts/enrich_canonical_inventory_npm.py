#!/usr/bin/env python3
"""Enrich canonical inventory with npm workspace/module dependency associations."""
from __future__ import annotations
import argparse, hashlib, json
from collections import deque
from pathlib import Path

def _stable_id(value):
    return "assoc-" + hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:20]

def enrich_inventory(inventory, graph):
    for key in ("assessment_id", "source_commit"):
        if inventory.get(key) != graph.get(key):
            raise ValueError(f"npm graph and canonical inventory disagree on {key}")
    if graph.get("ecosystem") != "npm":
        raise ValueError("Expected a normalized npm dependency graph")
    if graph.get("collection_status") != "complete":
        raise ValueError("Refusing to attribute packages from an incomplete npm graph")
    packages = {p["package_id"]: p for p in inventory.get("canonical_packages", [])}
    nodes = {n["node_id"]: n for n in graph.get("nodes", [])}
    outgoing, incoming = {}, {}
    for edge in graph.get("edges", []):
        source, target = edge.get("from_node_id"), edge.get("to_node_id")
        if source not in nodes or target not in nodes:
            raise ValueError(f"npm edge {edge.get('edge_id')} references an unknown node")
        outgoing.setdefault(source, []).append(edge)
        incoming.setdefault(target, []).append(edge)
    associations = inventory.setdefault("package_module_associations", [])
    existing = {a.get("association_id") for a in associations}
    added = unresolved_nodes = 0
    for module in graph.get("modules", []):
        roots = [x for x in module.get("root_node_ids", []) if x in nodes]
        if not roots:
            raise ValueError(f"npm module {module.get('module_id')} has no valid root node")
        depth, queue = {root: 0 for root in roots}, deque(roots)
        while queue:
            current = queue.popleft()
            for edge in outgoing.get(current, []):
                target, candidate = edge["to_node_id"], depth[current] + 1
                if target not in depth or candidate < depth[target]:
                    depth[target] = candidate
                    queue.append(target)
        selector = module.get("module_path") or module.get("module_name") or module["module_id"]
        coordinate = f"npm:{module.get('module_name', '')}@{module.get('module_version', '')}"
        for node_id, node_depth in depth.items():
            node = nodes[node_id]
            package_id = node.get("canonical_package_id")
            if not package_id or package_id not in packages:
                unresolved_nodes += 1
                continue
            node_edges = [None] if node_id in roots else [\n                edge for edge in incoming.get(node_id, [])\n                if edge["from_node_id"] in depth\n            ]
            for edge in node_edges:
                edge_id = edge.get("edge_id") if edge else "root"
                association_id = _stable_id((graph["assessment_id"], module["module_id"], node_id, edge_id))
                if association_id in existing:
                    continue
                record = {
                    "association_id": association_id, "assessment_id": inventory["assessment_id"],
                    "package_id": package_id, "module_selector": selector,
                    "module_coordinate": coordinate,
                    "dependency_scope": (edge or {}).get("scope") or "root",
                    "dependency_type": "npm", "dependency_depth": node_depth,
                    "resolution_status": "root" if edge is None else (edge.get("resolution_status") or "selected"),
                    "graph_assessment_id": graph["assessment_id"],
                    "dependency_path_reference": f"{module['module_id']}#{edge_id}",
                    "edge_from": nodes[edge["from_node_id"]].get("purl") if edge else None,
                    "edge_to": node.get("purl"), "occurrence_index": None,
                    "omission_reason": None, "ecosystem": "npm",
                }
                associations.append(record)
                existing.add(association_id)
                added += 1
    inventory.setdefault("summary", {})["module_associations"] = len(associations)
    inventory["summary"]["npm_module_associations"] = added
    inventory["summary"]["npm_unresolved_attribution_nodes"] = unresolved_nodes
    generation = inventory.setdefault("generation", {})
    artifacts = generation.setdefault("source_artifacts", {})
    artifacts["npm_graph"] = {"reference": "normalized-npm-dependency-graph.json", "sha256": None}
    generation["npm_graph_schema_version"] = graph.get("schema_version")
    generation["npm_graph_collection_status"] = graph.get("collection_status")
    generation["status"] = "complete"
    return inventory

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--graph", required=True)
    args = parser.parse_args()
    inventory_path, graph_path = Path(args.inventory), Path(args.graph)
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    result = enrich_inventory(inventory, graph)
    result["generation"]["source_artifacts"]["npm_graph"]["sha256"] = hashlib.sha256(graph_path.read_bytes()).hexdigest()
    inventory_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "canonical_packages": len(result.get("canonical_packages", [])),
        "total_module_associations": len(result.get("package_module_associations", [])),
        "npm_module_associations_added": result["summary"]["npm_module_associations"],
        "npm_unresolved_attribution_nodes": result["summary"]["npm_unresolved_attribution_nodes"],
        "npm_graph_schema_version": result["generation"]["npm_graph_schema_version"],
    }, indent=2))

if __name__ == "__main__":
    main()
