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


def _association_occurrence_index(record: dict[str, Any]) -> Any:
    value = record.get("occurrence_index")
    if value is None:
        reference = str(record.get("dependency_path_reference") or "")
        if "#" in reference:
            try:
                value = int(reference.rsplit("#", 1)[1])
            except ValueError:
                pass
    return value


def build_occurrence_enumeration_index(
    graph_rows: list[tuple[str, str, dict[str, Any]]], source_commit: str
) -> list[dict[str, Any]]:
    """Build immutable graph indexes once for reuse across all package enumerations."""
    indexes = []
    for ecosystem, graph_commit, graph in graph_rows:
        if str(graph_commit).lower() != source_commit.lower():
            raise ValueError("Normalized dependency graph commit differs from assessment source commit")
        nodes = {str(n.get("node_id")): n for n in graph.get("nodes", [])
                 if isinstance(n, dict) and n.get("node_id")}
        modules = {str(m.get("module_path") or ""): m for m in graph.get("modules", [])
                   if isinstance(m, dict)}
        adjacency_by_module: dict[str, dict[str, list[str]]] = {}
        target_edges_by_package: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        target_edges_by_purl: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        root_nodes_by_package: dict[str, list[tuple[str, str]]] = {}
        root_nodes_by_purl: dict[str, list[tuple[str, str]]] = {}

        for selector, module in modules.items():
            adjacency: dict[str, list[str]] = {}
            for root_id in module.get("root_node_ids", []):
                node_id = str(root_id)
                node = nodes.get(node_id)
                if node is None:
                    continue
                package_id = str(node.get("canonical_package_id") or "")
                purl = str(node.get("purl") or "")
                if package_id:
                    root_nodes_by_package.setdefault(package_id, []).append((selector, node_id))
                if purl:
                    root_nodes_by_purl.setdefault(purl, []).append((selector, node_id))

            adjacency_by_module[selector] = adjacency

        for edge in graph.get("edges", []):
            if not isinstance(edge, dict):
                continue
            source_id = str(edge.get("from_node_id") or "")
            target_id = str(edge.get("to_node_id") or "")
            if source_id not in nodes or target_id not in nodes:
                continue
            attrs = edge.get("attributes") or {}
            selector = str(attrs.get("module_selector") or "")
            if edge.get("resolution_status") == "selected":
                # An edge without a module selector historically participates in
                # each module's selected-path adjacency.
                target_selectors = [selector] if selector else list(adjacency_by_module)
                for module_selector in target_selectors:
                    if module_selector in adjacency_by_module:
                        adjacency_by_module[module_selector].setdefault(source_id, []).append(target_id)
            target = nodes[target_id]
            package_id = str(target.get("canonical_package_id") or "")
            purl = str(target.get("purl") or "")
            if package_id:
                target_edges_by_package.setdefault(package_id, []).append((selector, edge))
            if purl:
                target_edges_by_purl.setdefault(purl, []).append((selector, edge))

        indexes.append({
            "ecosystem": ecosystem, "graph_commit": graph_commit, "graph": graph,
            "nodes": nodes, "modules": modules,
            "adjacency_by_module": adjacency_by_module,
            "target_edges_by_package": target_edges_by_package,
            "target_edges_by_purl": target_edges_by_purl,
            "root_nodes_by_package": root_nodes_by_package,
            "root_nodes_by_purl": root_nodes_by_purl,
        })
    return indexes


def enumerate_all_package_occurrences(
    package_id: str, package_purl: str,
    module_associations: list[dict[str, Any]],
    graph_rows: list[tuple[str, str, dict[str, Any]]],
    source_commit: str,
    graph_index: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Enumerate occurrences using reusable graph indexes, then reconcile associations."""
    occurrences: list[dict[str, Any]] = []
    graph_sources: list[dict[str, Any]] = []
    matched_associations: set[int] = set()
    truncated = False
    graph_complete = True

    indexes = graph_index if graph_index is not None else build_occurrence_enumeration_index(
        graph_rows, source_commit
    )
    for index in indexes:
        ecosystem = index["ecosystem"]
        graph_commit = index["graph_commit"]
        graph = index["graph"]
        nodes = index["nodes"]
        modules = index["modules"]
        graph_sources.append({
            "ecosystem": ecosystem, "source_commit": graph_commit,
            "schema_version": graph.get("schema_version"),
            "collection_status": graph.get("collection_status"),
        })
        if str(graph.get("collection_status") or "").lower() not in {"complete", "success", "succeeded"}:
            graph_complete = False

        associations_by_module: dict[str, list[tuple[int, dict[str, Any]]]] = {}
        for idx, association in enumerate(module_associations):
            record = association.get("record") or {}
            rec_eco = str(record.get("ecosystem") or "").lower()
            if rec_eco and rec_eco != str(ecosystem).lower():
                continue
            selector = str(association.get("module_selector") or record.get("module_selector") or "")
            associations_by_module.setdefault(selector, []).append((idx, record))

        # Merge canonical-ID and purl lookups without scanning unrelated graph edges.
        candidate_edges = {}
        for selector, edge in index["target_edges_by_package"].get(package_id, []):
            candidate_edges[(selector, id(edge))] = (selector, edge)
        if package_purl:
            for selector, edge in index["target_edges_by_purl"].get(package_purl, []):
                candidate_edges[(selector, id(edge))] = (selector, edge)

        candidate_roots = set(index["root_nodes_by_package"].get(package_id, []))
        if package_purl:
            candidate_roots.update(index["root_nodes_by_purl"].get(package_purl, []))

        for selector, module in modules.items():
            roots = [str(x) for x in module.get("root_node_ids", []) if str(x) in nodes]
            module_associations_for_selector = associations_by_module.get(selector, [])
            for root_selector, node_id in candidate_roots:
                if root_selector != selector:
                    continue
                node = nodes[node_id]
                attrs = node.get("attributes") or {}
                root_index = attrs.get("occurrence_index")
                direct_matches = []
                for association_idx, record in module_associations_for_selector:
                    rec_index = _association_occurrence_index(record)
                    if rec_index is not None and root_index is not None and str(rec_index) == str(root_index):
                        direct_matches.append(association_idx)
                matched_associations.update(direct_matches)
                direct_records = [record for association_idx, record in module_associations_for_selector
                                  if association_idx in direct_matches]
                direct_scope = attrs.get("scope") or node.get("scope") or next(
                    (record.get("scope") for record in direct_records if record.get("scope")), None)
                occurrences.append({
                    "occurrence_id": f"{ecosystem}:{selector}:direct:{node_id}",
                    "occurrence_type": "direct", "ecosystem": ecosystem,
                    "module_selector": selector, "module_id": module.get("module_id"),
                    "module_name": module.get("module_name"), "module_path": selector,
                    "occurrence_index": attrs.get("occurrence_index"),
                    "resolution_status": str(node.get("resolution_status") or attrs.get("resolution_status") or "selected"),
                    "scope": direct_scope, "omission_reason": attrs.get("omission_reason"),
                    "parent_dependency": None, "path_complete": True,
                    "nodes": [_node_evidence(node)], "edge_id": None,
                    "association_match": bool(direct_matches),
                })

            adjacency = index["adjacency_by_module"].get(selector, {})
            for edge_selector, edge in candidate_edges.values():
                if edge_selector and edge_selector != selector:
                    continue
                attrs = edge.get("attributes") or {}
                # Preserve the original default-to-current-module behavior for edges
                # without an explicit module selector.
                if str(attrs.get("module_selector") or selector) != selector:
                    continue
                source_id = str(edge.get("from_node_id") or "")
                target_id = str(edge.get("to_node_id") or "")
                if source_id not in nodes or target_id not in nodes:
                    continue
                occurrence_index = attrs.get("occurrence_index")
                matched = []
                for association_idx, record in module_associations_for_selector:
                    rec_index = _association_occurrence_index(record)
                    if rec_index is not None and occurrence_index is not None and str(rec_index) == str(occurrence_index):
                        matched.append(association_idx)
                    elif rec_index is None and record.get("edge_from") == edge.get("from_node_id") and record.get("edge_to") == edge.get("to_node_id"):
                        matched.append(association_idx)
                matched_associations.update(matched)
                matched_records = [record for association_idx, record in module_associations_for_selector
                                   if association_idx in matched]
                prefixes, was_truncated = _simple_paths(
                    adjacency, roots, source_id, MAX_PATHS_PER_OCCURRENCE)
                if was_truncated:
                    truncated = True
                path_complete = bool(prefixes)
                if not prefixes:
                    prefixes = [[source_id]]
                status = str(edge.get("resolution_status") or attrs.get("resolution_status") or "unknown")
                for prefix in prefixes:
                    node_ids = prefix + [target_id]
                    occurrences.append({
                        "occurrence_id": f"{ecosystem}:{selector}:edge:{edge.get('edge_id') or occurrence_index or source_id+'>'+target_id}",
                        "occurrence_type": "transitive", "ecosystem": ecosystem,
                        "module_selector": selector, "module_id": module.get("module_id"),
                        "module_name": module.get("module_name"), "module_path": selector,
                        "occurrence_index": occurrence_index, "resolution_status": status,
                        "scope": attrs.get("scope") or next(
                            (record.get("scope") for record in matched_records if record.get("scope")), None
                        ) or (nodes[source_id].get("attributes") or {}).get("scope") or nodes[source_id].get("scope"),
                        "omission_reason": attrs.get("omission_reason"),
                        "parent_dependency": _node_evidence(nodes[source_id]),
                        "path_complete": path_complete,
                        "nodes": [_node_evidence(nodes[nid]) for nid in node_ids],
                        "edge_id": edge.get("edge_id"), "association_match": bool(matched),
                    })
                    if len(occurrences) >= MAX_TOTAL_OCCURRENCES:
                        truncated = True
                        break
                if truncated and len(occurrences) >= MAX_TOTAL_OCCURRENCES:
                    break
            if truncated and len(occurrences) >= MAX_TOTAL_OCCURRENCES:
                break
        if truncated and len(occurrences) >= MAX_TOTAL_OCCURRENCES:
            break

    unmatched_associations = max(0, len(module_associations) - len(matched_associations))
    if unmatched_associations or truncated:
        graph_complete = False
    occurrences.sort(key=lambda item: (
        item["module_selector"].casefold(), item["occurrence_type"],
        str(item.get("occurrence_index") or ""), str(item.get("occurrence_id") or "")
    ))
    unique_occurrences = {item["occurrence_id"]: item for item in occurrences}
    return {
        "occurrences": occurrences, "graph_sources": graph_sources,
        "reconciliation": {
            "complete": graph_complete, "truncated": truncated,
            "occurrence_count": len(unique_occurrences),
            "direct_count": sum(x["occurrence_type"] == "direct" for x in unique_occurrences.values()),
            "transitive_count": sum(x["occurrence_type"] == "transitive" for x in unique_occurrences.values()),
            "matched_associations": len(matched_associations),
            "unmatched_associations": unmatched_associations,
            "unmatched_association_indexes": sorted(set(range(len(module_associations))) - matched_associations),
            "max_occurrences": MAX_TOTAL_OCCURRENCES,
            "max_paths_per_occurrence": MAX_PATHS_PER_OCCURRENCE,
        },
    }

def expand_occurrence_descendants(occurrences: list[dict[str, Any]],
                                 graph_rows: list[tuple[str, str, dict[str, Any]]],
                                 source_commit: str,
                                 limit: int = MAX_PATHS_PER_OCCURRENCE) -> dict[str, list[dict[str, Any]]]:
    """Return selected downstream paths using one adjacency index per module.

    Descendant results are memoized by ecosystem/module/start node so repeated
    occurrences sharing a dependency node do not repeat the same graph traversal.
    """
    result: dict[str, list[dict[str, Any]]] = {}
    for ecosystem, graph_commit, graph in graph_rows:
        if str(graph_commit).lower() != source_commit.lower():
            raise ValueError("Normalized dependency graph commit differs from assessment source commit")
        nodes = {str(n.get("node_id")): n for n in graph.get("nodes", [])
                 if isinstance(n, dict) and n.get("node_id")}
        modules = {str(m.get("module_path") or ""): m for m in graph.get("modules", [])
                   if isinstance(m, dict)}
        adjacency_by_module: dict[str, dict[str, list[dict[str, Any]]]] = {}
        for edge in graph.get("edges", []):
            if not isinstance(edge, dict):
                continue
            attrs = edge.get("attributes") or {}
            selector = str(attrs.get("module_selector") or "")
            status = str(edge.get("resolution_status") or attrs.get("resolution_status") or "selected")
            src = str(edge.get("from_node_id") or "")
            dst = str(edge.get("to_node_id") or "")
            if status != "selected" or src not in nodes or dst not in nodes:
                continue
            adjacency_by_module.setdefault(selector, {}).setdefault(src, []).append(edge)
        for adjacency in adjacency_by_module.values():
            for outgoing in adjacency.values():
                outgoing.sort(key=lambda edge: str(edge.get("to_node_id") or ""))

        cache: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for occurrence in occurrences:
            if str(occurrence.get("ecosystem") or "").lower() != str(ecosystem).lower():
                continue
            selector = str(occurrence.get("module_selector") or "")
            if selector not in modules or not occurrence.get("nodes"):
                continue
            start = str(occurrence["nodes"][-1].get("node_id") or "")
            if start not in nodes:
                continue
            key = (selector, start)
            if key not in cache:
                adjacency = adjacency_by_module.get(selector, {})
                queue = deque([(start, [start])])
                descendants = []
                seen = set()
                explored = 0
                while queue and len(descendants) < limit:
                    current, path = queue.popleft()
                    explored += 1
                    if explored > MAX_PATH_STATES:
                        break
                    for edge in adjacency.get(current, []):
                        child = str(edge.get("to_node_id") or "")
                        if not child or child in path:
                            continue
                        next_path = path + [child]
                        path_key = tuple(next_path)
                        if path_key in seen:
                            continue
                        seen.add(path_key)
                        descendants.append({
                            "nodes": [_node_evidence(nodes[nid]) for nid in next_path[1:]],
                            "scope": (edge.get("attributes") or {}).get("scope"),
                            "resolution_status": "selected",
                            "edge_id": edge.get("edge_id"),
                        })
                        queue.append((child, next_path))
                        if len(descendants) >= limit:
                            break
                cache[key] = descendants
            if cache[key]:
                result[str(occurrence.get("occurrence_id") or "")] = cache[key]
    return result
