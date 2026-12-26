"""Canonical dependency occurrence reconstruction for compatibility jobs.

Inventory associations identify exact module-local edge occurrences. Selected paths
are used for candidate edits; omitted occurrences are retained as conflict evidence.
"""
from __future__ import annotations

from collections import deque
from typing import Any

MAX_PATHS_PER_OCCURRENCE = 25
MAX_TOTAL_OCCURRENCES = 500
MAX_PATH_STATES = 10000


def _node_evidence(node: dict[str, Any]) -> dict[str, Any]:
    return {
        "node_id": node.get("node_id"),
        "purl": node.get("purl"),
        "package_name": node.get("package_name"),
        "version": node.get("version"),
        "attributes": node.get("attributes") or {},
    }


def _simple_paths(adjacency: dict[str, list[str]], roots: list[str],
                  target: str, limit: int) -> tuple[list[list[str]], bool]:
    queue = deque((root, [root]) for root in roots)
    found: list[list[str]] = []
    truncated = False
    explored = 0
    while queue:
        explored += 1
        if explored > MAX_PATH_STATES:
            truncated = True
            break
        current, path = queue.popleft()
        if current == target:
            if len(found) < limit:
                found.append(path)
            else:
                truncated = True
                break
            continue
        for child in sorted(set(adjacency.get(current, []))):
            if child not in path:
                queue.append((child, path + [child]))
    return found, truncated


def build_dependency_context(package_id: str, package_purl: str,
                             module_associations: list[dict[str, Any]],
                             graph_rows: list[tuple[str, str, dict[str, Any]]],
                             source_commit: str) -> dict[str, Any]:
    """Reconstruct paths for every canonical association using its exact graph edge."""
    context: dict[str, Any] = {
        "package_id": package_id, "purl": package_purl,
        "module_associations": module_associations,
        "selected_paths": [], "associated_occurrences": [], "graph_sources": [],
        "path_enumeration": {
            "complete": True, "truncated": False,
            "missing_occurrences": 0, "occurrences_seen": 0,
            "max_paths_per_occurrence": MAX_PATHS_PER_OCCURRENCE,
            "max_total_occurrences": MAX_TOTAL_OCCURRENCES,
            "max_path_states": MAX_PATH_STATES,
        },
    }
    metadata = context["path_enumeration"]
    for ecosystem, graph_commit, graph in graph_rows:
        context["graph_sources"].append({
            "ecosystem": ecosystem, "source_commit": graph_commit,
            "schema_version": graph.get("schema_version"),
            "collection_status": graph.get("collection_status"),
        })
        if str(graph_commit).lower() != source_commit.lower():
            raise ValueError("Normalized dependency graph commit differs from assessment source commit")
        nodes = {n.get("node_id"): n for n in graph.get("nodes", [])
                 if isinstance(n, dict) and n.get("node_id")}
        edges = [e for e in graph.get("edges", []) if isinstance(e, dict)]
        modules = {str(m.get("module_path") or ""): m for m in graph.get("modules", [])}
        for association in module_associations:
            record = association.get("record") or {}
            record_ecosystem = str(record.get("ecosystem") or "").lower()
            if record_ecosystem and record_ecosystem != str(ecosystem).lower():
                continue
            selector = str(association.get("module_selector") or record.get("module_selector") or "")
            module = modules.get(selector)
            if module is None:
                metadata["missing_occurrences"] += 1
                metadata["complete"] = False
                continue
            occurrence_index = record.get("occurrence_index")
            if occurrence_index is None:
                reference = str(record.get("dependency_path_reference") or "")
                if "#" in reference:
                    try:
                        occurrence_index = int(reference.rsplit("#", 1)[1])
                    except ValueError:
                        occurrence_index = None
            candidates = []
            for edge in edges:
                attrs = edge.get("attributes") or {}
                if str(attrs.get("module_selector") or selector) != selector:
                    continue
                edge_index = attrs.get("occurrence_index")
                if occurrence_index is not None and str(edge_index) != str(occurrence_index):
                    continue
                if edge.get("to_node_id") not in nodes or edge.get("from_node_id") not in nodes:
                    continue
                candidates.append(edge)
            candidates = [edge for edge in candidates
                          if nodes[edge["to_node_id"]].get("canonical_package_id") == package_id
                          or nodes[edge["to_node_id"]].get("purl") == package_purl]
            if len(candidates) != 1:
                metadata["missing_occurrences"] += 1
                metadata["complete"] = False
                continue
            edge = candidates[0]
            status = str(edge.get("resolution_status") or record.get("resolution_status") or "unknown")
            # Prefix routes use selected edges only. The exact associated edge is
            # appended separately, preserving an omitted edge as an omitted occurrence.
            adjacency: dict[str, list[str]] = {}
            for candidate in edges:
                attrs = candidate.get("attributes") or {}
                if candidate.get("resolution_status") != "selected":
                    continue
                if str(attrs.get("module_selector") or selector) != selector:
                    continue
                source, target = candidate.get("from_node_id"), candidate.get("to_node_id")
                if source in nodes and target in nodes:
                    adjacency.setdefault(source, []).append(target)
            prefixes, was_truncated = _simple_paths(
                adjacency, [r for r in module.get("root_node_ids", []) if r in nodes],
                str(edge.get("from_node_id")), MAX_PATHS_PER_OCCURRENCE)
            if was_truncated:
                metadata["truncated"] = True
                metadata["complete"] = False
            path_complete = bool(prefixes)
            if not prefixes:
                # Preserve the exact package occurrence even when its parent
                # cannot be connected to a declared module root. The direct
                # edge is still useful remediation evidence, but it is not a
                # complete dependency path.
                metadata["missing_occurrences"] += 1
                metadata["complete"] = False
                prefixes = [[str(edge["from_node_id"])]]
            for prefix in prefixes:
                node_ids = prefix + [str(edge["to_node_id"])]
                occurrence = {
                    "path_complete": path_complete,
                    "ecosystem": ecosystem,
                    "association": record,
                    "module_selector": selector,
                    "module_id": module.get("module_id"),
                    "module_name": module.get("module_name"),
                    "module_path": selector,
                    "occurrence_index": occurrence_index,
                    "dependency_path_reference": record.get("dependency_path_reference"),
                    "resolution_status": status,
                    # Every matched graph edge has a dependency parent. Since module
                    # roots represent direct dependencies, a package reached through
                    # an edge is transitive relative to the module declaration.
                    "occurrence_type": "transitive",
                    "scope": (edge.get("attributes") or {}).get("scope") or record.get("scope"),
                    "parent_dependency": _node_evidence(nodes[str(edge.get("from_node_id"))]),
                    "omission_reason": (edge.get("attributes") or {}).get("omission_reason") or record.get("omission_reason"),
                    "edge_id": edge.get("edge_id"),
                    "edge_from": record.get("edge_from"),
                    "edge_to": record.get("edge_to"),
                    "nodes": [_node_evidence(nodes[node_id]) for node_id in node_ids],
                }
                context["associated_occurrences"].append(occurrence)
                metadata["occurrences_seen"] += 1
                if status == "selected" and path_complete:
                    context["selected_paths"].append({
                        key: occurrence[key] for key in (
                            "ecosystem", "module_id", "module_name", "module_path", "nodes"
                        )
                    })
                if metadata["occurrences_seen"] >= MAX_TOTAL_OCCURRENCES:
                    metadata["truncated"] = True
                    metadata["complete"] = False
                    return context
    if metadata["missing_occurrences"]:
        metadata["complete"] = False
    return context
