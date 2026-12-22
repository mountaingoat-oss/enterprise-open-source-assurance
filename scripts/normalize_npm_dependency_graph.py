#!/usr/bin/env python3
"""Build EOSA normalized npm dependency graph from npm package-lock v2/v3."""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
from pathlib import Path
from urllib.parse import quote


def stable_id(prefix: str, value: str) -> str:
    return prefix + "-" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def npm_purl(name: str, version: str | None) -> str | None:
    if not name or not version:
        return None
    encoded = "/".join(quote(part, safe="-._~") for part in name.split("/"))
    if name.startswith("@"):
        encoded = "%40" + "/".join(quote(part, safe="-._~") for part in name[1:].split("/"))
    return f"pkg:npm/{encoded}@{quote(str(version), safe='-._~+')}"


def _package_name(key: str, item: dict) -> str:
    if item.get("name"):
        return str(item["name"])
    parts = key.split("node_modules/")
    return parts[-1] if parts else key


def _resolve(parent_key: str, dependency: str, packages: dict) -> str | None:
    base = parent_key
    while True:
        candidate = (base + "/node_modules/" if base else "node_modules/") + dependency
        if candidate in packages:
            return candidate
        if not base:
            break
        if "/node_modules/" in base:
            base = base.rsplit("/node_modules/", 1)[0]
        else:
            base = ""
    return None


def normalize_npm_lock(lock: dict, inventory: dict, root: Path, assessment_id: str,
                       source_repository: str, source_commit: str, product: str, project_path: str = ".") -> dict:
    if lock.get("lockfileVersion") not in (2, 3):
        raise ValueError("Only npm package-lock.json lockfileVersion 2 and 3 are supported")
    packages = lock.get("packages")
    if not isinstance(packages, dict) or "" not in packages:
        raise ValueError("package-lock must contain the packages map and root package entry")
    if inventory.get("assessment_id") != assessment_id or inventory.get("source_commit") != source_commit:
        raise ValueError("Canonical inventory assessment/source commit does not match")

    canonical = {p.get("purl"): p.get("package_id") for p in inventory.get("canonical_packages", [])
                 if p.get("purl") and p.get("package_id")}
    root_entry = packages[""]
    root_name = str(root_entry.get("name") or root.name)
    root_version = str(root_entry.get("version") or "0.0.0")
    module_specs = [("", root_name, root_version)]
    root_manifest = root / "package.json"
    manifest_data = json.loads(root_manifest.read_text(encoding="utf-8")) if root_manifest.is_file() else {}
    workspace_config = manifest_data.get("workspaces", [])
    workspace_patterns = workspace_config.get("packages", []) if isinstance(workspace_config, dict) else workspace_config
    workspace_patterns = [pattern for pattern in workspace_patterns if isinstance(pattern, str) and not pattern.startswith("!")]
    for key, entry in sorted(packages.items()):
        if not key or "node_modules/" in key or not isinstance(entry, dict):
            continue
        if not any(fnmatch.fnmatch(key, pattern) for pattern in workspace_patterns):
            continue
        manifest = root / key / "package.json"
        if manifest.is_file():
            data = json.loads(manifest.read_text(encoding="utf-8"))
            module_specs.append((key, str(data.get("name") or key), str(data.get("version") or entry.get("version") or "0.0.0")))

    node_records = {}
    for key, entry in packages.items():
        if not key:
            name, version = root_name, root_version
        else:
            name, version = _package_name(key, entry), entry.get("version")
        purl = npm_purl(name, str(version)) if version else None
        node_records[key] = {
            "node_id": stable_id("npm", project_path + ":" + (key or ".")),
            "identity_status": "resolved" if purl else "unresolved",
            "package_name": name or key or root_name,
            "version": str(version) if version else None,
            "purl": purl,
            "canonical_package_id": canonical.get(purl),
            "package_manager": "npm",
            "integrity": entry.get("integrity"),
            "source_evidence": [{"file": (project_path.rstrip("/") + "/package-lock.json") if project_path != "." else "package-lock.json", "evidence_type": "lockfile", "locator": key or "."}],
            "attributes": {"lockfile_version": lock["lockfileVersion"], "resolved": entry.get("resolved"),
                           "link": entry.get("link", False), "dev": entry.get("dev", False),
                           "optional": entry.get("optional", False), "in_bundle": entry.get("inBundle", False)},
        }

    modules, edges, edge_seen = [], [], set()
    for selector, name, version in module_specs:
        root_key = selector
        if root_key not in node_records:
            raise ValueError(f"Workspace root {selector!r} is absent from package-lock")
        module_id = stable_id("module", project_path + ":" + (selector or "."))
        module_edges = []
        queue = [root_key]
        visited = set()
        while queue:
            parent = queue.pop(0)
            if parent in visited:
                continue
            visited.add(parent)
            entry = packages.get(parent, {})
            deps_by_scope = [
                (entry.get("dependencies", {}), "production", "depends_on"),
                (entry.get("devDependencies", {}), "development", "depends_on"),
                (entry.get("optionalDependencies", {}), "optional", "optional_depends_on"),
                (entry.get("peerDependencies", {}), "peer", "peer_depends_on"),
            ]
            for dependency_map, scope, relationship in deps_by_scope:
                for dep_name, requested in sorted((dependency_map or {}).items()):
                    target = _resolve(parent, dep_name, packages)
                    if target is None:
                        # npm lockfiles can represent peer/optional edges without a local package.
                        continue
                    edge_key = (selector, parent, target, scope)
                    if edge_key not in edge_seen:
                        edge_seen.add(edge_key)
                        edge = {
                            "edge_id": stable_id("edge", project_path + ":" + "\0".join(edge_key)),
                            "from_node_id": node_records[parent]["node_id"],
                            "to_node_id": node_records[target]["node_id"],
                            "relationship": relationship, "scope": scope,
                            "resolution_status": "selected",
                            "requested_version": str(requested) if requested is not None else None,
                            "resolved_version": node_records[target]["version"],
                            "source_evidence": [{"file": "package-lock.json", "evidence_type": "lockfile",
                                                 "locator": f"{parent or '.'} -> {dep_name}"}],
                            "attributes": {"module_selector": ((project_path.rstrip("/") + "/" + selector) if selector and project_path != "." else (selector or project_path)), "dependency_name": dep_name},
                        }
                        edges.append(edge)
                        module_edges.append(edge)
                    queue.append(target)
        module_path = (project_path.rstrip("/") + "/" + selector) if selector and project_path != "." else (selector or project_path)
        if not module_path:
            module_path = "."
        modules.append({
            "module_id": module_id, "module_name": name, "module_version": version,
            "module_path": module_path, "root_node_ids": [node_records[root_key]["node_id"]],
            "source_files": [f"{project_path}/{selector + '/' if selector else ''}package.json" if project_path != "." else f"{selector + '/' if selector else ''}package.json",
                             f"{project_path}/{selector + '/' if selector else ''}package-lock.json" if project_path != "." else f"{selector + '/' if selector else ''}package-lock.json"],
            "collection_status": "complete",
        })

    nodes = list(node_records.values())
    unresolved = sum(n["identity_status"] == "unresolved" for n in nodes)
    return {
        "schema_version": "1.0", "assessment_id": assessment_id,
        "source_repository": source_repository, "source_commit": source_commit, "product": product,
        "collector": {"name": "eosa-npm-lockfile-resolver", "version": "1.0"},
        "ecosystem": "npm", "collection_status": "complete",
        "completeness": {"modules_discovered": len(modules), "modules_collected": len(modules),
                         "modules_failed": 0, "nodes_collected": len(nodes), "edges_collected": len(edges),
                         "unresolved_identities": unresolved, "unresolved_edges": 0,
                         "coverage_notes": ["Derived from npm package-lock v2/v3 packages and dependency maps.",
                                            "Workspace dependency reachability is evaluated independently per workspace.",
                                            "No dependency installation or network resolution is performed."]},
        "modules": modules, "nodes": nodes, "edges": edges,
        "warnings": ["Lockfile relationships establish dependency presence, not runtime code reachability or exploitability.",
                     "Unresolved dependency references are omitted from selected edges and must be reviewed."],
        "errors": [],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lockfile", required=True)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--root", default=".")
    parser.add_argument("--assessment-id", required=True)
    parser.add_argument("--source-repository", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--product", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--project-path", default=".")
    args = parser.parse_args()
    lock = json.loads(Path(args.lockfile).read_text(encoding="utf-8"))
    inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    graph = normalize_npm_lock(lock, inventory, Path(args.root), args.assessment_id,
                               args.source_repository, args.source_commit, args.product, args.project_path)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(graph, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"modules": len(graph["modules"]), "nodes": len(graph["nodes"]),
                      "edges": len(graph["edges"]), "unresolved": graph["completeness"]["unresolved_identities"],
                      "output": str(output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
