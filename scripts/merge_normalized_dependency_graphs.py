#!/usr/bin/env python3
"""Merge per-project normalized graph documents for one ecosystem assessment."""
from __future__ import annotations
import argparse
import json
from pathlib import Path


def merge(graph_paths: list[Path]) -> dict:
    if not graph_paths:
        raise ValueError("At least one graph document is required")
    docs = [json.loads(path.read_text(encoding="utf-8")) for path in graph_paths]
    identity = ("schema_version", "assessment_id", "source_repository", "source_commit", "product", "ecosystem")
    for key in identity:
        if len({doc.get(key) for doc in docs}) != 1:
            raise ValueError(f"Graph documents disagree on {key}")
    modules, nodes, edges = [], [], []
    seen = {"modules": set(), "nodes": set(), "edges": set()}
    errors, warnings, notes = [], [], []
    discovered = collected = failed = unresolved = unresolved_edges = 0
    statuses = []
    for doc in docs:
        status = doc.get("collection_status")
        statuses.append(status)
        c = doc.get("completeness", {})
        discovered += c.get("modules_discovered", 0)
        collected += c.get("modules_collected", 0)
        failed += c.get("modules_failed", 0)
        unresolved += c.get("unresolved_identities", 0)
        unresolved_edges += c.get("unresolved_edges", 0)
        notes.extend(c.get("coverage_notes", []))
        errors.extend(doc.get("errors", []))
        warnings.extend(doc.get("warnings", []))
        for key, target, id_key in (("modules", modules, "module_id"), ("nodes", nodes, "node_id"), ("edges", edges, "edge_id")):
            for item in doc.get(key, []):
                identifier = item[id_key]
                if identifier in seen[key]:
                    raise ValueError(f"Duplicate {key[:-1]} identity while merging: {identifier}")
                seen[key].add(identifier)
                target.append(item)
    if failed or any(status != "complete" for status in statuses):
        collection_status = "partial" if collected or nodes or edges else "failed"
    else:
        collection_status = "complete"
    return {
        **{key: docs[0][key] for key in identity},
        "collector": {"name": "eosa-multi-project-graph-merge", "version": "1.0"},
        "collection_status": collection_status,
        "completeness": {
            "modules_discovered": discovered, "modules_collected": collected,
            "modules_failed": failed, "nodes_collected": len(nodes), "edges_collected": len(edges),
            "unresolved_identities": unresolved, "unresolved_edges": unresolved_edges,
            "coverage_notes": sorted(set(notes + [f"Merged {len(docs)} independently discovered project graph(s)."])),
        },
        "modules": modules, "nodes": nodes, "edges": edges,
        "warnings": sorted(set(warnings)), "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph", action="append", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    result = merge([Path(item) for item in args.graph])
    target = Path(args.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"projects": len(args.graph), "status": result["collection_status"],
                      "modules": len(result["modules"]), "nodes": len(result["nodes"]),
                      "edges": len(result["edges"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
