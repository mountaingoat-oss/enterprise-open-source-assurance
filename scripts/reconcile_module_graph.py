#!/usr/bin/env python3
"""Reconcile independent Stage 1C module graph evidence into Stage 2 inventory."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
from canonical_inventory import maven_coordinate_to_purl


def parse_coordinate(raw: str) -> dict:
    parts = raw.strip().split(\":\")
    result = {\"raw\": raw.strip(), \"group_id\": None, \"artifact_id\": None,\n              \"type\": None, \"classifier\": None, \"version\": None, \"scope\": None}
    if len(parts) >= 4:
        result[\"group_id\"], result[\"artifact_id\"], result[\"type\"] = parts[:3]
        if len(parts) == 5:
            result[\"version\"], result[\"scope\"] = parts[3:]
        elif len(parts) >= 6:
            result[\"classifier\"] = parts[3]
            result[\"version\"], result[\"scope\"] = parts[4:6]
    return result


def stable_id(prefix: str, value: object) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return prefix + hashlib.sha256(raw.encode()).hexdigest()[:20]


def reconcile(inventory: dict, graph: dict, graph_path: Path) -> dict:
    if graph.get("collection_status") != "complete":
        raise ValueError("Refusing incomplete Stage 1C graph")
    if graph.get("source_commit") != inventory.get("source_commit"):
        raise ValueError("Stage 1C source commit differs from Stage 2 inventory")
    modules = graph.get("module_results")
    if not isinstance(modules, list) or len(modules) != graph.get("modules_discovered"):
        raise ValueError("Stage 1C per-module result coverage is incomplete")
    packages = inventory.get("canonical_packages", [])
    by_purl = {p.get("purl"): p for p in packages}
    associations = inventory.setdefault("package_module_associations", [])
    existing = {a.get("association_id") for a in associations}
    observations = inventory.setdefault("package_observations", [])
    observation_ids = {o.get("observation_id") for o in observations}
    counts = {"modules": 0, "nodes": 0, "matched_nodes": 0, "unmatched_nodes": 0,
              "edges": 0, "associations_added": 0}
    for module in modules:
        selector = module.get("module_selector")
        coordinate = module.get("module")
        if not selector or not coordinate:
            raise ValueError(f"Stage 1C module lacks selector/coordinate: {module}")
        dot_file = module.get("dot_file")
        if not dot_file or not (graph_path.parent / dot_file).is_file():
            raise ValueError(f"Missing raw DOT evidence for module {selector}")
        nodes = module.get("nodes")
        edges = module.get("edges")
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise ValueError(f"Missing parsed nodes/edges for module {selector}")
        counts["modules"] += 1
        node_by_coordinate = {}
        for node in nodes:
            raw = node.get("coordinate") or node.get("raw")
            if not raw:
                continue
            parsed = parse_coordinate(raw)
            purl, _ = maven_coordinate_to_purl(parsed)
            package = by_purl.get(purl)
            counts["nodes"] += 1
            node_by_coordinate[raw] = (node, package)
            obs_id = stable_id("obs-", ["maven-module-aware", inventory["assessment_id"],
                                        selector, raw, dot_file])
            if obs_id not in observation_ids:
                observations.append({
                    "observation_id": obs_id, "assessment_id": inventory["assessment_id"],
                    "package_id": package.get("package_id") if package else None,
                    "source": "maven-module-aware",
                    "source_reference": f"{graph_path.name}#{selector}:{dot_file}",
                    "raw_identity": raw, "raw_purl": purl,
                    "raw_version": parsed.get("version"),
                    "source_metadata": {"module_selector": selector,
                                        "module_coordinate": coordinate,
                                        "dot_file": dot_file, "node": node},
                    "reconciliation_status": "matched" if package else "unmatched",
                    "identity_status": "validated" if purl else "unresolved",
                    "identity_reason": None if purl else "incomplete_maven_coordinate"
                })
                observation_ids.add(obs_id)
            if package:
                counts["matched_nodes"] += 1
            else:
                counts["unmatched_nodes"] += 1
        incoming = {e.get("to") for e in edges}
        edge_by_target = {}
        for edge_index, edge in enumerate(edges):
            source, target = edge.get("from"), edge.get("to")
            if source and target:
                edge_by_target.setdefault(target, []).append((edge_index, edge))
                counts["edges"] += 1
        # Associate each module node, including root nodes without incoming edges.
        for raw, (node, package) in node_by_coordinate.items():
            if not package:
                continue
            target_edges = edge_by_target.get(raw, [])
            if not target_edges:
                target_edges = [(-1, {"from": None, "to": raw,
                                      "resolution_status": "root"})]
            for edge_index, edge in target_edges:
                identity = [inventory["assessment_id"], package["package_id"],
                            selector, edge_index, edge.get("from"), edge.get("to")]
                association_id = stable_id("assoc-", identity)
                if association_id in existing:
                    continue
                associations.append({
                    "association_id": association_id,
                    "assessment_id": inventory["assessment_id"],
                    "package_id": package["package_id"],
                    "module_selector": selector,
                    "module_coordinate": coordinate,
                    "dependency_scope": node.get("scope"),
                    "dependency_type": node.get("type"),
                    "dependency_depth": None,
                    "resolution_status": edge.get("resolution_status", "selected"),
                    "graph_assessment_id": inventory["assessment_id"],
                    "dependency_path_reference": f"{selector}#{dot_file}:{edge_index}",
                    "edge_from": edge.get("from"), "edge_to": edge.get("to"),
                    "occurrence_index": edge.get("occurrence_index", edge_index if edge_index >= 0 else None),
                    "omission_reason": edge.get("omission_reason"),
                    "evidence_source": "stage-1c-module-aware-graph"
                })
                existing.add(association_id)
                counts["associations_added"] += 1
    inventory["generation"]["source_artifacts"]["module_aware_graph"] = {
        "reference": graph_path.name,
        "sha256": hashlib.sha256(graph_path.read_bytes()).hexdigest(),
        "modules_discovered": graph["modules_discovered"],
        "modules_collected": graph["modules_collected"],
        "nodes": sum(len(m.get("nodes", [])) for m in modules),
        "edges": sum(len(m.get("edges", [])) for m in modules),
        "graph_sha256": graph.get("graph_sha256")
    }
    inventory["summary"]["module_aware_observations"] = sum(
        o.get("source") == "maven-module-aware" for o in observations)
    inventory["summary"]["module_associations"] = len(associations)
    inventory["summary"]["module_aware_matched_nodes"] = counts["matched_nodes"]
    inventory["summary"]["module_aware_unmatched_nodes"] = counts["unmatched_nodes"]
    inventory["module_aware_reconciliation"] = counts
    return inventory


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--module-graph", required=True)
    args = parser.parse_args()
    inventory_path, graph_path = Path(args.inventory), Path(args.module_graph)
    try:
        inventory = json.loads(inventory_path.read_text())
        graph = json.loads(graph_path.read_text())
        result = reconcile(inventory, graph, graph_path)
        inventory_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\\n")
        print(json.dumps(result["module_aware_reconciliation"], sort_keys=True))
        return 0
    except Exception as exc:
        print(f"Stage 1C reconciliation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
