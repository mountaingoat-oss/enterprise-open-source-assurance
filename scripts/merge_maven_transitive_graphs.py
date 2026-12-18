#!/usr/bin/env python3
"""Merge parallel Maven resolver shard graphs into one validated graph."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


def merge_graphs(manifest: dict, shard_graphs: list[tuple[str, dict]]) -> dict:
    expected = list(manifest["selected_module_selectors"])
    expected_set = set(expected)
    selector_counts: dict[str, int] = defaultdict(int)
    module_results, failures = [], []
    nodes: dict[str, dict] = {}
    edge_occurrences: dict[tuple, dict] = {}
    edge_provenance: dict[tuple, set[tuple[str, str, int]]] = defaultdict(set)
    unresolved: dict[str, dict] = {}
    batch_status = []

    for batch_id, graph in shard_graphs:
        shard_selectors = graph.get("selected_module_selectors", [])
        for selector in shard_selectors:
            selector_counts[selector] += 1
        shard_module_results = graph.get("module_results", [])
        module_results.extend(shard_module_results)
        # Keep occurrence status in the identity: the same coordinate pair can
        # be selected on one path and omitted on another.
        for module_result in shard_module_results:
            module_gav = module_result.get("module") or "unknown"
            module_selector = module_result.get("module_selector") or "unknown"
            for edge_index, module_edge in enumerate(module_result.get("edges", [])):
                source, target = module_edge.get("from"), module_edge.get("to")
                if not source or not target:
                    continue
                status = module_edge.get("resolution_status", "selected")
                reason = module_edge.get("omission_reason")
                annotations = tuple(sorted(module_edge.get("annotations", [])))
                occurrence_index = module_edge.get("occurrence_index", edge_index)
                key = (source, target, status, reason, annotations, occurrence_index)
                edge_occurrences.setdefault(key, {
                    "from": source, "to": target,
                    "resolution_status": status,
                    "omission_reason": reason,
                    "annotations": list(annotations),
                    "occurrence_index": occurrence_index,
                })
                edge_provenance[key].add((module_gav, module_selector, occurrence_index))
        failures.extend([{**failure, "batch_id": batch_id}
                         for failure in graph.get("failures", [])])
        for node in graph.get("nodes", []):
            coordinate = node.get("raw") or node.get("coordinate")
            if not coordinate:
                continue
            current = nodes.setdefault(coordinate, {
                **node, "raw": coordinate, "declared_in_modules": [],
                "annotations": [], "omitted_occurrences": 0,
            })
            current["declared_in_modules"] = sorted(
                set(current["declared_in_modules"]) |
                set(node.get("declared_in_modules", []))
            )
            current["annotations"] = sorted(
                set(current["annotations"]) | set(node.get("annotations", []))
            )
            current["omitted_occurrences"] += node.get("omitted_occurrences", 0)
        for item in graph.get("resolution_completeness", {}).get(
                "unresolved_internal_reactor_dependencies", []):
            unresolved[item.get("dependency_coordinate", json.dumps(item, sort_keys=True))] = item
        batch_status.append({
            "batch_id": batch_id,
            "modules_selected": graph.get("modules_selected", len(shard_selectors)),
            "modules_resolved": graph.get("modules_resolved", 0),
            "modules_failed": graph.get("modules_failed", len(graph.get("failures", []))),
            # A shard is expected to be incomplete relative to the full reactor.
            # The aggregator, not an individual shard, decides global completeness.
            "shard_status": (
                "partial"
                if graph.get("collection_status") == "incomplete"
                and graph.get("modules_selected", len(shard_selectors)) < len(expected)
                and graph.get("modules_failed", 0) == 0
                and not graph.get("resolution_completeness", {}).get(
                    "unresolved_internal_reactor_dependencies", []
                )
                and not graph.get("integrity_errors", [])
                else graph.get("collection_status", "unknown")
            ),
        })

    duplicates = sorted(selector for selector, count in selector_counts.items() if count > 1)
    unexpected = sorted(set(selector_counts) - expected_set)
    missing = sorted(expected_set - set(selector_counts))
    resolved_selectors = {
        item.get("module_selector") for item in module_results
        if item.get("module_selector")
    }
    unresolved_selectors = sorted(expected_set - resolved_selectors)
    edges = {(item["from"], item["to"]) for item in edge_occurrences.values()}
    missing_edge_endpoints = sorted(
        {endpoint for edge in edges for endpoint in edge if endpoint not in nodes}
    )
    failures.extend(
        {"module_selector": selector, "error": "Expected module was not resolved by any batch"}
        for selector in unresolved_selectors if selector not in {
            item.get("module_selector") for item in failures
        }
    )
    integrity_errors = []
    edges_without_module_provenance = sorted(
        [list(key) for key in edge_occurrences if not edge_provenance.get(key)]
    )
    module_edges_missing_from_shard_union = []
    if edges_without_module_provenance:
        integrity_errors.append({
            "type": "edge_missing_module_provenance",
            "edges": edges_without_module_provenance,
        })
    if module_edges_missing_from_shard_union:
        integrity_errors.append({
            "type": "module_edge_missing_from_global_union",
            "edges": module_edges_missing_from_shard_union,
        })
    if duplicates:
        integrity_errors.append({"type": "duplicate_module_assignment", "modules": duplicates})
    if unexpected:
        integrity_errors.append({"type": "unexpected_module_assignment", "modules": unexpected})
    if missing:
        integrity_errors.append({"type": "missing_batch_assignment", "modules": missing})
    if missing_edge_endpoints:
        integrity_errors.append({"type": "missing_edge_endpoints", "nodes": missing_edge_endpoints})

    all_resolved_once = (
        len(resolved_selectors) == len(expected) and
        all(selector_counts.get(selector) == 1 for selector in expected)
    )
    complete = all_resolved_once and not failures and not unresolved and not integrity_errors
    node_list = [nodes[key] for key in sorted(nodes)]
    edge_list = []
    for key in sorted(edge_occurrences, key=lambda item: tuple("" if v is None else str(v) for v in item)):
        edge = dict(edge_occurrences[key])
        edge["provenance"] = [
            {"module": module, "module_selector": selector,
             "occurrence_index": occurrence_index}
            for module, selector, occurrence_index in sorted(edge_provenance[key])
        ]
        edge_list.append(edge)
    graph = {
        "schema_version": "1.4-reactor-transitive-batched-occurrences",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_commit": manifest.get("source_commit"),
        "root_pom": "pom.xml",
        "maven_dependency_plugin": "3.8.1",
        "resolution_mode": "root-reactor-parallel-batches",
        "modules_discovered": manifest.get("modules_discovered", len(expected)),
        "modules_selected": len(expected),
        "selected_module_selectors": expected,
        "modules_resolved": len(resolved_selectors),
        "modules_failed": len(expected_set - resolved_selectors),
        "collection_status": "complete" if complete else "incomplete",
        "resolution_completeness": {
            "status": "complete" if complete else "incomplete",
            "unresolved_internal_reactor_dependencies": sorted(
                unresolved.values(), key=lambda item: item.get("dependency_coordinate", "")
            ),
            "unresolved_internal_reactor_dependency_count": len(unresolved),
            "note": "A complete status requires every manifest module to resolve exactly once, no failed modules, no unresolved internal reactor dependencies, and valid edge endpoints. Absence of missing-POM warnings alone is not proof of completeness.",
        },
        "summary": {
            "unique_nodes": len(node_list),
            "unique_edges": len(edge_list),
            "selected_edge_occurrences": sum(
                len(e["provenance"]) for e in edge_list
                if e["resolution_status"] == "selected"
            ),
            "omitted_edge_occurrences": sum(
                len(e["provenance"]) for e in edge_list
                if e["resolution_status"] == "omitted"
            ),
            "module_graphs": len(module_results),
            "batches_expected": manifest.get("batch_count", len(shard_graphs)),
            "batches_received": len(shard_graphs),
        },
        "batch_summary": batch_status,
        "nodes": node_list,
        "edges": edge_list,
        "module_results": module_results,
        "failures": failures,
        "integrity_errors": integrity_errors,
        "limitations": [
            "Maven Dependency Plugin uses Maven Resolver; this is not a custom standalone Resolver.",
            "Maven warning detection records missing POMs; it cannot prove every possible resolution failure is represented by a warning.",
            "Only edges with resolution_status=selected represent Maven-selected paths; omitted occurrences are retained for diagnostics and must not be traversed for resolved-path impact analysis.",
            "Resolved dependencies do not prove vulnerable code is reachable or exploitable.",
            "Profiles, settings, mirrors, JDK, Maven version and command-line options affect the graph.",
            "Untrusted POM model building must run in an isolated credential-free runner.",
        ],
    }
    canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    graph["graph_sha256"] = hashlib.sha256(canonical).hexdigest()
    return graph


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--batches-dir", required=True)
    parser.add_argument("--output-dir", default="merged-graph")
    args = parser.parse_args()
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    batches_dir = Path(args.batches_dir)
    shard_graphs = []
    for batch in manifest["batches"]:
        batch_id = batch["batch_id"]
        graph_path = batches_dir / f"nifi-resolver-{batch_id}" / "transitive-dependency-graph.json"
        if not graph_path.is_file():
            print(f"[AGGREGATOR] Missing graph artifact for {batch_id}: {graph_path}")
            continue
        graph = json.loads(graph_path.read_text(encoding="utf-8"))
        shard_graphs.append((batch_id, graph))
    graph = merge_graphs(manifest, shard_graphs)
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    graph_path = output / "transitive-dependency-graph.json"
    graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    report = {
        "collection_status": graph["collection_status"],
        "modules_discovered": graph["modules_discovered"],
        "modules_selected": graph["modules_selected"],
        "modules_resolved": graph["modules_resolved"],
        "modules_failed": graph["modules_failed"],
        "unique_nodes": graph["summary"]["unique_nodes"],
        "unique_edges": graph["summary"]["unique_edges"],
        "batches_expected": graph["summary"]["batches_expected"],
        "batches_received": graph["summary"]["batches_received"],
        "unresolved_internal_reactor_dependencies":
            graph["resolution_completeness"]["unresolved_internal_reactor_dependency_count"],
        "integrity_errors": graph["integrity_errors"],
    }
    (output / "resolver-summary.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if graph["collection_status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
