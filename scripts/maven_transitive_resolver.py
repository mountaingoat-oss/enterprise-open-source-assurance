#!/usr/bin/env python3
"""Resolve and normalize Maven dependency trees from the NiFi reactor."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

try:
    from scripts.maven_dependency_graph import discover_poms, module_coordinates
except ImportError:
    from maven_dependency_graph import discover_poms, module_coordinates

PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree"
EDGE_RE = re.compile(r'^\s*"(?P<source>.+?)"\s*->\s*"(?P<target>.+?)"')
NODE_RE = re.compile(r'^\s*"(?P<node>.+?)"\s*;?\s*$')
DIGRAPH_RE = re.compile(r'^\s*digraph\s+"(?P<root>[^"]+)"')
MISSING_POM_RE = re.compile(
    r"The POM for (?P<group>[^:\s]+):(?P<artifact>[^:\s]+):"
    r"(?P<type>[^:\s]+):(?P<version>[^\s]+) is missing"
)
POM_NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def module_selector(root_pom: Path, module_pom: Path) -> str:
    relative = module_pom.parent.relative_to(root_pom.parent)
    return relative.as_posix() if relative.parts else "."


def command_for_module(root_pom: Path, selector: str, dot_path: Path,
                       mvn: str = "mvn") -> list[str]:
    # -am is essential: -pl alone builds a one-project reactor and prevents
    # Maven's workspace reader from seeing sibling NiFi SNAPSHOT artifacts.
    # The project.build.directory expression gives each selected/upstream
    # reactor project its own output file, avoiding collisions during -am.
    return [mvn, "-B", "-ntp", "-f", str(root_pom), "-pl", selector, "-am",
            PLUGIN, "-DoutputType=dot",
            "-DoutputFile=${project.build.directory}/eosa-dependency-tree.dot",
            "-Dverbose"]


def normalize_dot_label(label: str) -> tuple[str, bool, list[str]]:
    """Strip DOT's omitted/mediation annotations without corrupting GAVTC."""
    value = label.strip()
    omitted = value.startswith("(")
    if omitted:
        value = value[1:].strip()
    annotations: list[str] = []
    # Maven appends explanatory text after the coordinate, for example
    # ' (version managed from 1.2)' or ' - omitted for duplicate)'.
    cut_points = [p for p in (value.find(" ("), value.find(" - ")) if p >= 0]
    if cut_points:
        cut = min(cut_points)
        annotations.append(value[cut:].strip())
        value = value[:cut].strip()
    value = value.strip()
    return value, omitted, annotations


def parse_dot_normalized(dot_text: str) -> tuple[dict[str, dict], set[tuple[str, str]]]:
    nodes: dict[str, dict] = {}
    edges: set[tuple[str, str]] = set()

    def add(label: str) -> str:
        coordinate, omitted, annotations = normalize_dot_label(label)
        if not coordinate or coordinate.count(":") < 4:
            return coordinate
        entry = nodes.setdefault(coordinate, {
            "coordinate": coordinate, "omitted_occurrences": 0,
            "annotations": set(),
        })
        if omitted:
            entry["omitted_occurrences"] += 1
        entry["annotations"].update(annotations)
        return coordinate

    for line in dot_text.splitlines():
        graph_header = DIGRAPH_RE.match(line)
        if graph_header:
            # Maven encodes the selected project root in the digraph name,
            # not as a standalone DOT node declaration.
            add(graph_header.group("root"))
            continue
        edge = EDGE_RE.match(line)
        if edge:
            source, target = add(edge.group("source")), add(edge.group("target"))
            if source and target:
                edges.add((source, target))
            continue
        node = NODE_RE.match(line)
        if node and ":" in node.group("node"):
            add(node.group("node"))
    for entry in nodes.values():
        entry["annotations"] = sorted(entry["annotations"])
    return nodes, edges


def missing_poms(output: str, reactor_coordinates: dict[str, str]) -> list[dict]:
    found = []
    for match in MISSING_POM_RE.finditer(output):
        gav = f"{match.group('group')}:{match.group('artifact')}:{match.group('version')}"
        internal_module = reactor_coordinates.get(gav)
        found.append({
            "group_id": match.group("group"),
            "artifact_id": match.group("artifact"),
            "type": match.group("type"),
            "version": match.group("version"),
            "dependency_coordinate": gav,
            "is_internal_reactor_dependency": internal_module is not None,
            "reactor_module": internal_module,
            "resolution_status": "unresolved_missing_pom",
        })
    return found


def select_modules(poms: list[Path], requested: str | None) -> list[Path]:
    """Select reactor modules by artifactId, relative path, or full GAV.

    Every requested token must match exactly one discovered module. Ambiguous
    or unknown selectors fail closed rather than silently testing another set.
    """
    if not requested or not requested.strip():
        return poms
    wanted = [item.strip() for item in requested.split(",") if item.strip()]
    if not wanted:
        return poms
    selected: list[Path] = []
    used: set[Path] = set()
    for token in wanted:
        matches = [
            pom for pom in poms
            if token in {
                module_selector(poms[0], pom),
                module_coordinates(pom),
                module_coordinates(pom).split(":")[1],
            }
        ]
        if len(matches) != 1:
            raise ValueError(
                f"Module selector {token!r} matched {len(matches)} modules; "
                "use an exact artifactId, reactor-relative path, or GAV"
            )
        if matches[0] in used:
            raise ValueError(f"Duplicate module selector: {token}")
        used.add(matches[0])
        selected.append(matches[0])
    return selected


def module_root_coordinate(module_pom: Path) -> str:
    """Return Maven's root G:A:P:V coordinate (root nodes have no scope)."""
    gav = module_coordinates(module_pom).split(":")
    pom_root = ET.parse(module_pom).getroot()
    packaging = (pom_root.findtext("m:packaging", default="jar", namespaces=POM_NS) or "jar").strip()
    return f"{gav[0]}:{gav[1]}:{packaging}:{gav[2]}"


def resolve_module(root_pom: Path, module_pom: Path, output_dir: Path,
                   mvn: str, timeout: int, reactor_coordinates: dict[str, str]) -> dict:
    module = module_coordinates(module_pom)
    selector = module_selector(root_pom, module_pom)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", module)
    dot_path = output_dir / f"{safe_name}.dot"
    command = command_for_module(root_pom, selector, dot_path, mvn)
    print(f"[RESOLVER] Module: {module}", flush=True)
    print(f"[RESOLVER] Reactor selector: {selector}", flush=True)
    print(f"[RESOLVER] Command: {' '.join(command)}", flush=True)
    started = time.monotonic()
    try:
        completed = subprocess.run(command, cwd=root_pom.parent, timeout=timeout,
                                   check=False, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Maven timed out for {module} after {timeout}s") from exc
    elapsed = round(time.monotonic() - started, 2)
    # Preserve complete Maven output in the Actions log after each module.
    print(completed.stdout or "", end="", flush=True)
    if completed.returncode:
        raise RuntimeError(f"dependency:tree failed for {module}; exit={completed.returncode}")
    # Maven runs the goal for the selected module and its upstream reactor
    # prerequisites. Read only the selected module's project-local DOT file.
    module_dot = module_pom.parent / "target" / "eosa-dependency-tree.dot"
    if not module_dot.is_file():
        raise RuntimeError(
            f"Maven did not create selected-module DOT output: {module_dot}; "
            "check Maven outputFile interpolation and reactor selection"
        )
    dot_path.write_text(module_dot.read_text(encoding="utf-8", errors="replace"),
                        encoding="utf-8")
    nodes, edges = parse_dot_normalized(dot_path.read_text(encoding="utf-8", errors="replace"))
    if not nodes:
        raise RuntimeError(f"dependency:tree produced an empty graph for {module}")
    # Maven DOT declares the selected project as G:A:P:V, without a scope.
    # Keep that root as a first-class node so every edge endpoint is present.
    root_coordinate = module_root_coordinate(module_pom)
    nodes.setdefault(root_coordinate, {
        "coordinate": root_coordinate, "omitted_occurrences": 0,
        "annotations": set(),
    })
    missing = missing_poms(completed.stdout or "", reactor_coordinates)
    # Preserve node metadata as JSON-safe records. Returning only coordinate
    # strings here caused collect() to call .items() on a list during merge.
    node_records = [
        {
            "coordinate": coordinate,
            "omitted_occurrences": details["omitted_occurrences"],
            "annotations": sorted(details["annotations"]),
        }
        for coordinate, details in sorted(nodes.items())
    ]
    return {
        "module": module, "module_selector": selector, "pom": str(module_pom),
        "dot_file": dot_path.name, "nodes": node_records,
        "edges": [{"from": a, "to": b} for a, b in sorted(edges)],
        "node_count": len(node_records), "edge_count": len(edges),
        "missing_poms": missing, "elapsed_seconds": elapsed,
    }


def aggregate_node_records(module_results: list[dict]) -> tuple[dict[str, dict], dict[str, set[str]]]:
    """Merge JSON-safe per-module node records without losing metadata."""
    all_nodes: dict[str, dict] = {}
    node_modules: dict[str, set[str]] = defaultdict(set)
    for result in module_results:
        for details in result["nodes"]:
            coordinate = details["coordinate"]
            node_modules[coordinate].add(result["module"])
            current = all_nodes.setdefault(coordinate, {
                "coordinate": coordinate, "omitted_occurrences": 0,
                "annotations": set(),
            })
            current["omitted_occurrences"] += details["omitted_occurrences"]
            current["annotations"].update(details["annotations"])
    return all_nodes, node_modules


def collect(root_pom: Path, output_dir: Path, mvn: str = "mvn",
            timeout: int = 600, max_modules: int = 10,
            requested_modules: str | None = None) -> dict:
    root_pom = root_pom.resolve()
    if not root_pom.is_file():
        raise FileNotFoundError(f"Root POM not found: {root_pom}")
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    poms = discover_poms(root_pom)
    selected = select_modules(poms, requested_modules)
    reactor_coordinates = {}
    for pom in poms:
        coordinate = module_coordinates(pom)
        parts = coordinate.split(":")
        if len(parts) == 3:
            reactor_coordinates[f"{parts[0]}:{parts[1]}:{parts[2]}"] = coordinate
    if requested_modules and requested_modules.strip():
        # Explicit module selection takes precedence over the bounded sample.
        pass
    else:
        selected = poms[:max_modules] if max_modules > 0 else poms
    results, failures = [], []
    for index, pom in enumerate(selected, 1):
        try:
            results.append(resolve_module(root_pom, pom, output_dir, mvn,
                                          timeout, reactor_coordinates))
        except Exception as exc:
            failures.append({"pom": str(pom), "error": str(exc)})
            print(f"[RESOLVER] FAILED {pom}: {exc}", file=sys.stderr, flush=True)
        progress = {
            "schema_version": "1.1-reactor-transitive",
            "status": "incomplete", "modules_discovered": len(poms),
            "modules_selected": len(selected), "modules_processed": index,
            "modules_resolved": len(results), "modules_failed": len(failures),
            "failures": failures,
        }
        (output_dir / "resolver-progress.json").write_text(
            json.dumps(progress, indent=2) + "\n", encoding="utf-8")
        print(f"[RESOLVER] Progress {index}/{len(selected)}; "
              f"resolved={len(results)}; failed={len(failures)}", flush=True)

    all_nodes, node_modules = aggregate_node_records(results)
    all_edges: set[tuple[str, str]] = set()
    unresolved_internal: dict[str, dict] = {}
    for result in results:
        for edge in result["edges"]:
            all_edges.add((edge["from"], edge["to"]))
        for missing in result["missing_poms"]:
            if missing["is_internal_reactor_dependency"]:
                unresolved_internal[missing["dependency_coordinate"]] = missing

    nodes = []
    for coordinate in sorted(all_nodes):
        details = all_nodes[coordinate]
        parts = coordinate.split(":")
        node = {
            "raw": coordinate, "group_id": parts[0], "artifact_id": parts[1],
            "type": parts[2] if len(parts) > 2 else None,
            "classifier": None, "version": None, "scope": None,
            "declared_in_modules": sorted(node_modules[coordinate]),
            "omitted_occurrences": details["omitted_occurrences"],
            "annotations": sorted(details["annotations"]),
        }
        if len(parts) == 4:
            # Maven DOT root coordinates use G:A:T:V (no dependency scope).
            node["version"] = parts[3]
        elif len(parts) == 5:
            node["version"], node["scope"] = parts[3:5]
        elif len(parts) >= 6:
            node["classifier"], node["version"], node["scope"] = parts[3:6]
        nodes.append(node)

    unresolved = sorted(unresolved_internal.values(), key=lambda x: x["dependency_coordinate"])
    status = "complete" if not failures and len(selected) == len(poms) and not unresolved else "incomplete"
    graph = {
        "schema_version": "1.1-reactor-transitive",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root_pom": str(root_pom), "maven_dependency_plugin": "3.8.1",
        "resolution_mode": "root-reactor-selected-module",
        "modules_discovered": len(poms), "modules_selected": len(selected),
        "selected_module_selectors": [module_selector(root_pom, p) for p in selected],
        "modules_resolved": len(results), "modules_failed": len(failures),
        "collection_status": status,
        "resolution_completeness": {
            "status": "incomplete" if unresolved else "no_internal_missing_pom_warnings",
            "unresolved_internal_reactor_dependencies": unresolved,
            "unresolved_internal_reactor_dependency_count": len(unresolved),
            "note": "Absence of missing-POM warnings is not by itself proof of complete reactor resolution; validate against representative module dependencies and an independent Maven invocation.",
        },
        "summary": {"unique_nodes": len(nodes), "unique_edges": len(all_edges),
                    "module_graphs": len(results)},
        "nodes": nodes,
        "edges": [{"from": a, "to": b} for a, b in sorted(all_edges)],
        "module_results": results, "failures": failures,
        "limitations": [
            "Maven Dependency Plugin uses Maven Resolver; this is not a custom standalone Resolver.",
            "Maven warning detection records missing POMs; it cannot prove every possible resolution failure is represented by a warning.",
            "A bounded module sample is incomplete and must not be consumed as a full-repository assurance result.",
            "Profiles, settings, mirrors, JDK, Maven version and command-line options affect the graph.",
            "Resolved dependencies do not prove vulnerable code is reachable or exploitable.",
            "Run untrusted POM model building in an isolated credential-free runner.",
        ],
    }
    canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    graph["graph_sha256"] = hashlib.sha256(canonical).hexdigest()
    (output_dir / "transitive-dependency-graph.json").write_text(
        json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    return graph


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pom", default="pom.xml")
    parser.add_argument("--output-dir", default="transitive-dependency-graph")
    parser.add_argument("--maven", default="mvn")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--max-modules", type=int, default=10,
                        help="Maximum modules; 0 means all (ignored when --modules is set)")
    parser.add_argument("--modules", default=None,
                        help="Comma-separated exact module artifactIds, reactor-relative paths, or GAVs")
    args = parser.parse_args()
    try:
        graph = collect(Path(args.pom), Path(args.output_dir), args.maven,
                        args.timeout, args.max_modules, args.modules)
        print(f"Resolved modules: {graph['modules_resolved']}/{graph['modules_selected']}")
        print(f"Unique nodes: {graph['summary']['unique_nodes']}")
        print(f"Unique edges: {graph['summary']['unique_edges']}")
        print("Unresolved internal reactor dependencies: "
              f"{graph['resolution_completeness']['unresolved_internal_reactor_dependency_count']}")
        print(f"Status: {graph['collection_status']}")
        return 2 if graph["modules_failed"] or graph["resolution_completeness"]["unresolved_internal_reactor_dependency_count"] else 0
    except Exception as exc:
        print(f"Transitive dependency resolution failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
)
DIGRAPH_RE = re.compile(r'^\s*digraph\s+"(?P<root>[^"]+)"')
MISSING_POM_RE = re.compile(
    r"The POM for (?P<group>[^:\s]+):(?P<artifact>[^:\s]+):"
    r"(?P<type>[^:\s]+):(?P<version>[^\s]+) is missing"
)
POM_NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def module_selector(root_pom: Path, module_pom: Path) -> str:
    relative = module_pom.parent.relative_to(root_pom.parent)
    return relative.as_posix() if relative.parts else "."


def command_for_module(root_pom: Path, selector: str, dot_path: Path,
                       mvn: str = "mvn") -> list[str]:
    # -am is essential: -pl alone builds a one-project reactor and prevents
    # Maven's workspace reader from seeing sibling NiFi SNAPSHOT artifacts.
    # The project.build.directory expression gives each selected/upstream
    # reactor project its own output file, avoiding collisions during -am.
    return [mvn, "-B", "-ntp", "-f", str(root_pom), "-pl", selector, "-am",
            PLUGIN, "-DoutputType=dot",
            "-DoutputFile=${project.build.directory}/eosa-dependency-tree.dot",
            "-Dverbose"]


def normalize_dot_label(label: str) -> tuple[str, bool, list[str]]:
    """Strip DOT's omitted/mediation annotations without corrupting GAVTC."""
    value = label.strip()
    omitted = value.startswith("(")
    if omitted:
        value = value[1:].strip()
    annotations: list[str] = []
    # Maven appends explanatory text after the coordinate, for example
    # ' (version managed from 1.2)' or ' - omitted for duplicate)'.
    cut_points = [p for p in (value.find(" ("), value.find(" - ")) if p >= 0]
    if cut_points:
        cut = min(cut_points)
        annotations.append(value[cut:].strip())
        value = value[:cut].strip()
    value = value.strip()
    return value, omitted, annotations


def parse_dot_normalized(dot_text: str) -> tuple[dict[str, dict], set[tuple[str, str]]]:
    nodes: dict[str, dict] = {}
    edges: set[tuple[str, str]] = set()

    def add(label: str) -> str:
        coordinate, omitted, annotations = normalize_dot_label(label)
        if not coordinate or coordinate.count(":") < 4:
            return coordinate
        entry = nodes.setdefault(coordinate, {
            "coordinate": coordinate, "omitted_occurrences": 0,
            "annotations": set(),
        })
        if omitted:
            entry["omitted_occurrences"] += 1
        entry["annotations"].update(annotations)
        return coordinate

    for line in dot_text.splitlines():
        graph_header = DIGRAPH_RE.match(line)
        if graph_header:
            # Maven encodes the selected project root in the digraph name,
            # not as a standalone DOT node declaration.
            add(graph_header.group("root"))
            continue
        edge = EDGE_RE.match(line)
        if edge:
            source, target = add(edge.group("source")), add(edge.group("target"))
            if source and target:
                edges.add((source, target))
            continue
        node = NODE_RE.match(line)
        if node and ":" in node.group("node"):
            add(node.group("node"))
    for entry in nodes.values():
        entry["annotations"] = sorted(entry["annotations"])
    return nodes, edges


def missing_poms(output: str, reactor_coordinates: dict[str, str]) -> list[dict]:
    found = []
    for match in MISSING_POM_RE.finditer(output):
        gav = f"{match.group('group')}:{match.group('artifact')}:{match.group('version')}"
        internal_module = reactor_coordinates.get(gav)
        found.append({
            "group_id": match.group("group"),
            "artifact_id": match.group("artifact"),
            "type": match.group("type"),
            "version": match.group("version"),
            "dependency_coordinate": gav,
            "is_internal_reactor_dependency": internal_module is not None,
            "reactor_module": internal_module,
            "resolution_status": "unresolved_missing_pom",
        })
    return found


def select_modules(poms: list[Path], requested: str | None) -> list[Path]:
    """Select reactor modules by artifactId, relative path, or full GAV.

    Every requested token must match exactly one discovered module. Ambiguous
    or unknown selectors fail closed rather than silently testing another set.
    """
    if not requested or not requested.strip():
        return poms
    wanted = [item.strip() for item in requested.split(",") if item.strip()]
    if not wanted:
        return poms
    selected: list[Path] = []
    used: set[Path] = set()
    for token in wanted:
        matches = [
            pom for pom in poms
            if token in {
                module_selector(poms[0], pom),
                module_coordinates(pom),
                module_coordinates(pom).split(":")[1],
            }
        ]
        if len(matches) != 1:
            raise ValueError(
                f"Module selector {token!r} matched {len(matches)} modules; "
                "use an exact artifactId, reactor-relative path, or GAV"
            )
        if matches[0] in used:
            raise ValueError(f"Duplicate module selector: {token}")
        used.add(matches[0])
        selected.append(matches[0])
    return selected


def module_root_coordinate(module_pom: Path) -> str:
    """Return Maven's root G:A:P:V coordinate (root nodes have no scope)."""
    gav = module_coordinates(module_pom).split(":")
    pom_root = ET.parse(module_pom).getroot()
    packaging = (pom_root.findtext("m:packaging", default="jar", namespaces=POM_NS) or "jar").strip()
    return f"{gav[0]}:{gav[1]}:{packaging}:{gav[2]}"


def resolve_module(root_pom: Path, module_pom: Path, output_dir: Path,
                   mvn: str, timeout: int, reactor_coordinates: dict[str, str]) -> dict:
    module = module_coordinates(module_pom)
    selector = module_selector(root_pom, module_pom)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", module)
    dot_path = output_dir / f"{safe_name}.dot"
    command = command_for_module(root_pom, selector, dot_path, mvn)
    print(f"[RESOLVER] Module: {module}", flush=True)
    print(f"[RESOLVER] Reactor selector: {selector}", flush=True)
    print(f"[RESOLVER] Command: {' '.join(command)}", flush=True)
    started = time.monotonic()
    try:
        completed = subprocess.run(command, cwd=root_pom.parent, timeout=timeout,
                                   check=False, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Maven timed out for {module} after {timeout}s") from exc
    elapsed = round(time.monotonic() - started, 2)
    # Preserve complete Maven output in the Actions log after each module.
    print(completed.stdout or "", end="", flush=True)
    if completed.returncode:
        raise RuntimeError(f"dependency:tree failed for {module}; exit={completed.returncode}")
    # Maven runs the goal for the selected module and its upstream reactor
    # prerequisites. Read only the selected module's project-local DOT file.
    module_dot = module_pom.parent / "target" / "eosa-dependency-tree.dot"
    if not module_dot.is_file():
        raise RuntimeError(
            f"Maven did not create selected-module DOT output: {module_dot}; "
            "check Maven outputFile interpolation and reactor selection"
        )
    dot_path.write_text(module_dot.read_text(encoding="utf-8", errors="replace"),
                        encoding="utf-8")
    nodes, edges = parse_dot_normalized(dot_path.read_text(encoding="utf-8", errors="replace"))
    if not nodes:
        raise RuntimeError(f"dependency:tree produced an empty graph for {module}")
    # Maven DOT declares the selected project as G:A:P:V, without a scope.
    # Keep that root as a first-class node so every edge endpoint is present.
    root_coordinate = module_root_coordinate(module_pom)
    nodes.setdefault(root_coordinate, {
        "coordinate": root_coordinate, "omitted_occurrences": 0,
        "annotations": set(),
    })
    missing = missing_poms(completed.stdout or "", reactor_coordinates)
    # Preserve node metadata as JSON-safe records. Returning only coordinate
    # strings here caused collect() to call .items() on a list during merge.
    node_records = [
        {
            "coordinate": coordinate,
            "omitted_occurrences": details["omitted_occurrences"],
            "annotations": sorted(details["annotations"]),
        }
        for coordinate, details in sorted(nodes.items())
    ]
    return {
        "module": module, "module_selector": selector, "pom": str(module_pom),
        "dot_file": dot_path.name, "nodes": node_records,
        "edges": [{"from": a, "to": b} for a, b in sorted(edges)],
        "node_count": len(node_records), "edge_count": len(edges),
        "missing_poms": missing, "elapsed_seconds": elapsed,
    }


def aggregate_node_records(module_results: list[dict]) -> tuple[dict[str, dict], dict[str, set[str]]]:
    """Merge JSON-safe per-module node records without losing metadata."""
    all_nodes: dict[str, dict] = {}
    node_modules: dict[str, set[str]] = defaultdict(set)
    for result in module_results:
        for details in result["nodes"]:
            coordinate = details["coordinate"]
            node_modules[coordinate].add(result["module"])
            current = all_nodes.setdefault(coordinate, {
                "coordinate": coordinate, "omitted_occurrences": 0,
                "annotations": set(),
            })
            current["omitted_occurrences"] += details["omitted_occurrences"]
            current["annotations"].update(details["annotations"])
    return all_nodes, node_modules


def collect(root_pom: Path, output_dir: Path, mvn: str = "mvn",
            timeout: int = 600, max_modules: int = 10,
            requested_modules: str | None = None) -> dict:
    root_pom = root_pom.resolve()
    if not root_pom.is_file():
        raise FileNotFoundError(f"Root POM not found: {root_pom}")
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    poms = discover_poms(root_pom)
    selected = select_modules(poms, requested_modules)
    reactor_coordinates = {}
    for pom in poms:
        coordinate = module_coordinates(pom)
        parts = coordinate.split(":")
        if len(parts) == 3:
            reactor_coordinates[f"{parts[0]}:{parts[1]}:{parts[2]}"] = coordinate
    if requested_modules and requested_modules.strip():
        # Explicit module selection takes precedence over the bounded sample.
        pass
    else:
        selected = poms[:max_modules] if max_modules > 0 else poms
    results, failures = [], []
    for index, pom in enumerate(selected, 1):
        try:
            results.append(resolve_module(root_pom, pom, output_dir, mvn,
                                          timeout, reactor_coordinates))
        except Exception as exc:
            failures.append({"pom": str(pom), "error": str(exc)})
            print(f"[RESOLVER] FAILED {pom}: {exc}", file=sys.stderr, flush=True)
        progress = {
            "schema_version": "1.1-reactor-transitive",
            "status": "incomplete", "modules_discovered": len(poms),
            "modules_selected": len(selected), "modules_processed": index,
            "modules_resolved": len(results), "modules_failed": len(failures),
            "failures": failures,
        }
        (output_dir / "resolver-progress.json").write_text(
            json.dumps(progress, indent=2) + "\n", encoding="utf-8")
        print(f"[RESOLVER] Progress {index}/{len(selected)}; "
              f"resolved={len(results)}; failed={len(failures)}", flush=True)

    all_nodes, node_modules = aggregate_node_records(results)
    all_edges: set[tuple[str, str]] = set()
    unresolved_internal: dict[str, dict] = {}
    for result in results:
        for edge in result["edges"]:
            all_edges.add((edge["from"], edge["to"]))
        for missing in result["missing_poms"]:
            if missing["is_internal_reactor_dependency"]:
                unresolved_internal[missing["dependency_coordinate"]] = missing

    nodes = []
    for coordinate in sorted(all_nodes):
        details = all_nodes[coordinate]
        parts = coordinate.split(":")
        node = {
            "raw": coordinate, "group_id": parts[0], "artifact_id": parts[1],
            "type": parts[2] if len(parts) > 2 else None,
            "classifier": None, "version": None, "scope": None,
            "declared_in_modules": sorted(node_modules[coordinate]),
            "omitted_occurrences": details["omitted_occurrences"],
            "annotations": sorted(details["annotations"]),
        }
        if len(parts) == 4:
            # Maven DOT root coordinates use G:A:T:V (no dependency scope).
            node["version"] = parts[3]
        elif len(parts) == 5:
            node["version"], node["scope"] = parts[3:5]
        elif len(parts) >= 6:
            node["classifier"], node["version"], node["scope"] = parts[3:6]
        nodes.append(node)

    unresolved = sorted(unresolved_internal.values(), key=lambda x: x["dependency_coordinate"])
    status = "complete" if not failures and len(selected) == len(poms) and not unresolved else "incomplete"
    graph = {
        "schema_version": "1.1-reactor-transitive",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root_pom": str(root_pom), "maven_dependency_plugin": "3.8.1",
        "resolution_mode": "root-reactor-selected-module",
        "modules_discovered": len(poms), "modules_selected": len(selected),
        "selected_module_selectors": [module_selector(root_pom, p) for p in selected],
        "modules_resolved": len(results), "modules_failed": len(failures),
        "collection_status": status,
        "resolution_completeness": {
            "status": "incomplete" if unresolved else "no_internal_missing_pom_warnings",
            "unresolved_internal_reactor_dependencies": unresolved,
            "unresolved_internal_reactor_dependency_count": len(unresolved),
            "note": "Absence of missing-POM warnings is not by itself proof of complete reactor resolution; validate against representative module dependencies and an independent Maven invocation.",
        },
        "summary": {"unique_nodes": len(nodes), "unique_edges": len(all_edges),
                    "module_graphs": len(results)},
        "nodes": nodes,
        "edges": [{"from": a, "to": b} for a, b in sorted(all_edges)],
        "module_results": results, "failures": failures,
        "limitations": [
            "Maven Dependency Plugin uses Maven Resolver; this is not a custom standalone Resolver.",
            "Maven warning detection records missing POMs; it cannot prove every possible resolution failure is represented by a warning.",
            "A bounded module sample is incomplete and must not be consumed as a full-repository assurance result.",
            "Profiles, settings, mirrors, JDK, Maven version and command-line options affect the graph.",
            "Resolved dependencies do not prove vulnerable code is reachable or exploitable.",
            "Run untrusted POM model building in an isolated credential-free runner.",
        ],
    }
    canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    graph["graph_sha256"] = hashlib.sha256(canonical).hexdigest()
    (output_dir / "transitive-dependency-graph.json").write_text(
        json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    return graph


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pom", default="pom.xml")
    parser.add_argument("--output-dir", default="transitive-dependency-graph")
    parser.add_argument("--maven", default="mvn")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--max-modules", type=int, default=10,
                        help="Maximum modules; 0 means all (ignored when --modules is set)")
    parser.add_argument("--modules", default=None,
                        help="Comma-separated exact module artifactIds, reactor-relative paths, or GAVs")
    args = parser.parse_args()
    try:
        graph = collect(Path(args.pom), Path(args.output_dir), args.maven,
                        args.timeout, args.max_modules, args.modules)
        print(f"Resolved modules: {graph['modules_resolved']}/{graph['modules_selected']}")
        print(f"Unique nodes: {graph['summary']['unique_nodes']}")
        print(f"Unique edges: {graph['summary']['unique_edges']}")
        print("Unresolved internal reactor dependencies: "
              f"{graph['resolution_completeness']['unresolved_internal_reactor_dependency_count']}")
        print(f"Status: {graph['collection_status']}")
        return 2 if graph["modules_failed"] or graph["resolution_completeness"]["unresolved_internal_reactor_dependency_count"] else 0
    except Exception as exc:
        print(f"Transitive dependency resolution failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
)
DIGRAPH_RE = re.compile(r'^\s*digraph\s+"(?P<root>[^"]+)"')
MISSING_POM_RE = re.compile(
    r"The POM for (?P<group>[^:\s]+):(?P<artifact>[^:\s]+):"
    r"(?P<type>[^:\s]+):(?P<version>[^\s]+) is missing"
)
POM_NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def module_selector(root_pom: Path, module_pom: Path) -> str:
    relative = module_pom.parent.relative_to(root_pom.parent)
    return relative.as_posix() if relative.parts else "."


def command_for_module(root_pom: Path, selector: str, dot_path: Path,
                       mvn: str = "mvn") -> list[str]:
    # -am is essential: -pl alone builds a one-project reactor and prevents
    # Maven's workspace reader from seeing sibling NiFi SNAPSHOT artifacts.
    # The project.build.directory expression gives each selected/upstream
    # reactor project its own output file, avoiding collisions during -am.
    return [mvn, "-B", "-ntp", "-f", str(root_pom), "-pl", selector, "-am",
            PLUGIN, "-DoutputType=dot",
            "-DoutputFile=${project.build.directory}/eosa-dependency-tree.dot",
            "-Dverbose"]


def normalize_dot_label(label: str) -> tuple[str, bool, list[str]]:
    """Strip DOT's omitted/mediation annotations without corrupting GAVTC."""
    value = label.strip()
    omitted = value.startswith("(")
    if omitted:
        value = value[1:].strip()
    annotations: list[str] = []
    # Maven appends explanatory text after the coordinate, for example
    # ' (version managed from 1.2)' or ' - omitted for duplicate)'.
    cut_points = [p for p in (value.find(" ("), value.find(" - ")) if p >= 0]
    if cut_points:
        cut = min(cut_points)
        annotations.append(value[cut:].strip())
        value = value[:cut].strip()
    value = value.strip()
    return value, omitted, annotations


def parse_dot_normalized(dot_text: str) -> tuple[dict[str, dict], set[tuple[str, str]]]:
    nodes: dict[str, dict] = {}
    edges: set[tuple[str, str]] = set()

    def add(label: str) -> str:
        coordinate, omitted, annotations = normalize_dot_label(label)
        if not coordinate or coordinate.count(":") < 4:
            return coordinate
        entry = nodes.setdefault(coordinate, {
            "coordinate": coordinate, "omitted_occurrences": 0,
            "annotations": set(),
        })
        if omitted:
            entry["omitted_occurrences"] += 1
        entry["annotations"].update(annotations)
        return coordinate

    for line in dot_text.splitlines():
        graph_header = DIGRAPH_RE.match(line)
        if graph_header:
            # Maven encodes the selected project root in the digraph name,
            # not as a standalone DOT node declaration.
            add(graph_header.group("root"))
            continue
        edge = EDGE_RE.match(line)
        if edge:
            source, target = add(edge.group("source")), add(edge.group("target"))
            if source and target:
                edges.add((source, target))
            continue
        node = NODE_RE.match(line)
        if node and ":" in node.group("node"):
            add(node.group("node"))
    for entry in nodes.values():
        entry["annotations"] = sorted(entry["annotations"])
    return nodes, edges


def missing_poms(output: str, reactor_coordinates: dict[str, str]) -> list[dict]:
    found = []
    for match in MISSING_POM_RE.finditer(output):
        gav = f"{match.group('group')}:{match.group('artifact')}:{match.group('version')}"
        internal_module = reactor_coordinates.get(gav)
        found.append({
            "group_id": match.group("group"),
            "artifact_id": match.group("artifact"),
            "type": match.group("type"),
            "version": match.group("version"),
            "dependency_coordinate": gav,
            "is_internal_reactor_dependency": internal_module is not None,
            "reactor_module": internal_module,
            "resolution_status": "unresolved_missing_pom",
        })
    return found


def select_modules(poms: list[Path], requested: str | None) -> list[Path]:
    """Select reactor modules by artifactId, relative path, or full GAV.

    Every requested token must match exactly one discovered module. Ambiguous
    or unknown selectors fail closed rather than silently testing another set.
    """
    if not requested or not requested.strip():
        return poms
    wanted = [item.strip() for item in requested.split(",") if item.strip()]
    if not wanted:
        return poms
    selected: list[Path] = []
    used: set[Path] = set()
    for token in wanted:
        matches = [
            pom for pom in poms
            if token in {
                module_selector(poms[0], pom),
                module_coordinates(pom),
                module_coordinates(pom).split(":")[1],
            }
        ]
        if len(matches) != 1:
            raise ValueError(
                f"Module selector {token!r} matched {len(matches)} modules; "
                "use an exact artifactId, reactor-relative path, or GAV"
            )
        if matches[0] in used:
            raise ValueError(f"Duplicate module selector: {token}")
        used.add(matches[0])
        selected.append(matches[0])
    return selected


def module_root_coordinate(module_pom: Path) -> str:
    """Return Maven's root G:A:P:V coordinate (root nodes have no scope)."""
    gav = module_coordinates(module_pom).split(":")
    pom_root = ET.parse(module_pom).getroot()
    packaging = (pom_root.findtext("m:packaging", default="jar", namespaces=POM_NS) or "jar").strip()
    return f"{gav[0]}:{gav[1]}:{packaging}:{gav[2]}"


def resolve_module(root_pom: Path, module_pom: Path, output_dir: Path,
                   mvn: str, timeout: int, reactor_coordinates: dict[str, str]) -> dict:
    module = module_coordinates(module_pom)
    selector = module_selector(root_pom, module_pom)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", module)
    dot_path = output_dir / f"{safe_name}.dot"
    command = command_for_module(root_pom, selector, dot_path, mvn)
    print(f"[RESOLVER] Module: {module}", flush=True)
    print(f"[RESOLVER] Reactor selector: {selector}", flush=True)
    print(f"[RESOLVER] Command: {' '.join(command)}", flush=True)
    started = time.monotonic()
    try:
        completed = subprocess.run(command, cwd=root_pom.parent, timeout=timeout,
                                   check=False, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Maven timed out for {module} after {timeout}s") from exc
    elapsed = round(time.monotonic() - started, 2)
    # Preserve complete Maven output in the Actions log after each module.
    print(completed.stdout or "", end="", flush=True)
    if completed.returncode:
        raise RuntimeError(f"dependency:tree failed for {module}; exit={completed.returncode}")
    # Maven runs the goal for the selected module and its upstream reactor
    # prerequisites. Read only the selected module's project-local DOT file.
    module_dot = module_pom.parent / "target" / "eosa-dependency-tree.dot"
    if not module_dot.is_file():
        raise RuntimeError(
            f"Maven did not create selected-module DOT output: {module_dot}; "
            "check Maven outputFile interpolation and reactor selection"
        )
    dot_path.write_text(module_dot.read_text(encoding="utf-8", errors="replace"),
                        encoding="utf-8")
    nodes, edges = parse_dot_normalized(dot_path.read_text(encoding="utf-8", errors="replace"))
    if not nodes:
        raise RuntimeError(f"dependency:tree produced an empty graph for {module}")
    # Maven DOT declares the selected project as G:A:P:V, without a scope.
    # Keep that root as a first-class node so every edge endpoint is present.
    root_coordinate = module_root_coordinate(module_pom)
    nodes.setdefault(root_coordinate, {
        "coordinate": root_coordinate, "omitted_occurrences": 0,
        "annotations": set(),
    })
    missing = missing_poms(completed.stdout or "", reactor_coordinates)
    # Preserve node metadata as JSON-safe records. Returning only coordinate
    # strings here caused collect() to call .items() on a list during merge.
    node_records = [
        {
            "coordinate": coordinate,
            "omitted_occurrences": details["omitted_occurrences"],
            "annotations": sorted(details["annotations"]),
        }
        for coordinate, details in sorted(nodes.items())
    ]
    return {
        "module": module, "module_selector": selector, "pom": str(module_pom),
        "dot_file": dot_path.name, "nodes": node_records,
        "edges": [{"from": a, "to": b} for a, b in sorted(edges)],
        "node_count": len(node_records), "edge_count": len(edges),
        "missing_poms": missing, "elapsed_seconds": elapsed,
    }


def aggregate_node_records(module_results: list[dict]) -> tuple[dict[str, dict], dict[str, set[str]]]:
    """Merge JSON-safe per-module node records without losing metadata."""
    all_nodes: dict[str, dict] = {}
    node_modules: dict[str, set[str]] = defaultdict(set)
    for result in module_results:
        for details in result["nodes"]:
            coordinate = details["coordinate"]
            node_modules[coordinate].add(result["module"])
            current = all_nodes.setdefault(coordinate, {
                "coordinate": coordinate, "omitted_occurrences": 0,
                "annotations": set(),
            })
            current["omitted_occurrences"] += details["omitted_occurrences"]
            current["annotations"].update(details["annotations"])
    return all_nodes, node_modules


def collect(root_pom: Path, output_dir: Path, mvn: str = "mvn",
            timeout: int = 600, max_modules: int = 10,
            requested_modules: str | None = None) -> dict:
    root_pom = root_pom.resolve()
    if not root_pom.is_file():
        raise FileNotFoundError(f"Root POM not found: {root_pom}")
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    poms = discover_poms(root_pom)
    selected = select_modules(poms, requested_modules)
    reactor_coordinates = {}
    for pom in poms:
        coordinate = module_coordinates(pom)
        parts = coordinate.split(":")
        if len(parts) == 3:
            reactor_coordinates[f"{parts[0]}:{parts[1]}:{parts[2]}"] = coordinate
    if requested_modules and requested_modules.strip():
        # Explicit module selection takes precedence over the bounded sample.
        pass
    else:
        selected = poms[:max_modules] if max_modules > 0 else poms
    results, failures = [], []
    for index, pom in enumerate(selected, 1):
        try:
            results.append(resolve_module(root_pom, pom, output_dir, mvn,
                                          timeout, reactor_coordinates))
        except Exception as exc:
            failures.append({"pom": str(pom), "error": str(exc)})
            print(f"[RESOLVER] FAILED {pom}: {exc}", file=sys.stderr, flush=True)
        progress = {
            "schema_version": "1.1-reactor-transitive",
            "status": "incomplete", "modules_discovered": len(poms),
            "modules_selected": len(selected), "modules_processed": index,
            "modules_resolved": len(results), "modules_failed": len(failures),
            "failures": failures,
        }
        (output_dir / "resolver-progress.json").write_text(
            json.dumps(progress, indent=2) + "\n", encoding="utf-8")
        print(f"[RESOLVER] Progress {index}/{len(selected)}; "
              f"resolved={len(results)}; failed={len(failures)}", flush=True)

    all_nodes, node_modules = aggregate_node_records(results)
    all_edges: set[tuple[str, str]] = set()
    unresolved_internal: dict[str, dict] = {}
    for result in results:
        for edge in result["edges"]:
            all_edges.add((edge["from"], edge["to"]))
        for missing in result["missing_poms"]:
            if missing["is_internal_reactor_dependency"]:
                unresolved_internal[missing["dependency_coordinate"]] = missing

    nodes = []
    for coordinate in sorted(all_nodes):
        details = all_nodes[coordinate]
        parts = coordinate.split(":")
        node = {
            "raw": coordinate, "group_id": parts[0], "artifact_id": parts[1],
            "type": parts[2] if len(parts) > 2 else None,
            "classifier": None, "version": None, "scope": None,
            "declared_in_modules": sorted(node_modules[coordinate]),
            "omitted_occurrences": details["omitted_occurrences"],
            "annotations": sorted(details["annotations"]),
        }
        if len(parts) == 4:
            # Maven DOT root coordinates use G:A:T:V (no dependency scope).
            node["version"] = parts[3]
        elif len(parts) == 5:
            node["version"], node["scope"] = parts[3:5]
        elif len(parts) >= 6:
            node["classifier"], node["version"], node["scope"] = parts[3:6]
        nodes.append(node)

    unresolved = sorted(unresolved_internal.values(), key=lambda x: x["dependency_coordinate"])
    status = "complete" if not failures and len(selected) == len(poms) and not unresolved else "incomplete"
    graph = {
        "schema_version": "1.1-reactor-transitive",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root_pom": str(root_pom), "maven_dependency_plugin": "3.8.1",
        "resolution_mode": "root-reactor-selected-module",
        "modules_discovered": len(poms), "modules_selected": len(selected),
        "selected_module_selectors": [module_selector(root_pom, p) for p in selected],
        "modules_resolved": len(results), "modules_failed": len(failures),
        "collection_status": status,
        "resolution_completeness": {
            "status": "incomplete" if unresolved else "no_internal_missing_pom_warnings",
            "unresolved_internal_reactor_dependencies": unresolved,
            "unresolved_internal_reactor_dependency_count": len(unresolved),
            "note": "Absence of missing-POM warnings is not by itself proof of complete reactor resolution; validate against representative module dependencies and an independent Maven invocation.",
        },
        "summary": {"unique_nodes": len(nodes), "unique_edges": len(all_edges),
                    "module_graphs": len(results)},
        "nodes": nodes,
        "edges": [{"from": a, "to": b} for a, b in sorted(all_edges)],
        "module_results": results, "failures": failures,
        "limitations": [
            "Maven Dependency Plugin uses Maven Resolver; this is not a custom standalone Resolver.",
            "Maven warning detection records missing POMs; it cannot prove every possible resolution failure is represented by a warning.",
            "A bounded module sample is incomplete and must not be consumed as a full-repository assurance result.",
            "Profiles, settings, mirrors, JDK, Maven version and command-line options affect the graph.",
            "Resolved dependencies do not prove vulnerable code is reachable or exploitable.",
            "Run untrusted POM model building in an isolated credential-free runner.",
        ],
    }
    canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    graph["graph_sha256"] = hashlib.sha256(canonical).hexdigest()
    (output_dir / "transitive-dependency-graph.json").write_text(
        json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    return graph


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pom", default="pom.xml")
    parser.add_argument("--output-dir", default="transitive-dependency-graph")
    parser.add_argument("--maven", default="mvn")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--max-modules", type=int, default=10,
                        help="Maximum modules; 0 means all (ignored when --modules is set)")
    parser.add_argument("--modules", default=None,
                        help="Comma-separated exact module artifactIds, reactor-relative paths, or GAVs")
    args = parser.parse_args()
    try:
        graph = collect(Path(args.pom), Path(args.output_dir), args.maven,
                        args.timeout, args.max_modules, args.modules)
        print(f"Resolved modules: {graph['modules_resolved']}/{graph['modules_selected']}")
        print(f"Unique nodes: {graph['summary']['unique_nodes']}")
        print(f"Unique edges: {graph['summary']['unique_edges']}")
        print("Unresolved internal reactor dependencies: "
              f"{graph['resolution_completeness']['unresolved_internal_reactor_dependency_count']}")
        print(f"Status: {graph['collection_status']}")
        return 2 if graph["modules_failed"] or graph["resolution_completeness"]["unresolved_internal_reactor_dependency_count"] else 0
    except Exception as exc:
        print(f"Transitive dependency resolution failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
)
DIGRAPH_RE = re.compile(r'^\s*digraph\s+"(?P<root>[^"]+)"')
MISSING_POM_RE = re.compile(
    r"The POM for (?P<group>[^:\s]+):(?P<artifact>[^:\s]+):"
    r"(?P<type>[^:\s]+):(?P<version>[^\s]+) is missing"
)
POM_NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def module_selector(root_pom: Path, module_pom: Path) -> str:
    relative = module_pom.parent.relative_to(root_pom.parent)
    return relative.as_posix() if relative.parts else "."


def command_for_module(root_pom: Path, selector: str, dot_path: Path,
                       mvn: str = "mvn") -> list[str]:
    # -am is essential: -pl alone builds a one-project reactor and prevents
    # Maven's workspace reader from seeing sibling NiFi SNAPSHOT artifacts.
    # The project.build.directory expression gives each selected/upstream
    # reactor project its own output file, avoiding collisions during -am.
    return [mvn, "-B", "-ntp", "-f", str(root_pom), "-pl", selector, "-am",
            PLUGIN, "-DoutputType=dot",
            "-DoutputFile=${project.build.directory}/eosa-dependency-tree.dot",
            "-Dverbose"]


def normalize_dot_label(label: str) -> tuple[str, bool, list[str]]:
    """Strip DOT's omitted/mediation annotations without corrupting GAVTC."""
    value = label.strip()
    omitted = value.startswith("(")
    if omitted:
        value = value[1:].strip()
    annotations: list[str] = []
    # Maven appends explanatory text after the coordinate, for example
    # ' (version managed from 1.2)' or ' - omitted for duplicate)'.
    cut_points = [p for p in (value.find(" ("), value.find(" - ")) if p >= 0]
    if cut_points:
        cut = min(cut_points)
        annotations.append(value[cut:].strip())
        value = value[:cut].strip()
    value = value.strip()
    return value, omitted, annotations


def parse_dot_normalized(dot_text: str) -> tuple[dict[str, dict], set[tuple[str, str]]]:
    nodes: dict[str, dict] = {}
    edges: set[tuple[str, str]] = set()

    def add(label: str) -> str:
        coordinate, omitted, annotations = normalize_dot_label(label)
        if not coordinate or coordinate.count(":") < 4:
            return coordinate
        entry = nodes.setdefault(coordinate, {
            "coordinate": coordinate, "omitted_occurrences": 0,
            "annotations": set(),
        })
        if omitted:
            entry["omitted_occurrences"] += 1
        entry["annotations"].update(annotations)
        return coordinate

    for line in dot_text.splitlines():
        graph_header = DIGRAPH_RE.match(line)
        if graph_header:
            # Maven encodes the selected project root in the digraph name,
            # not as a standalone DOT node declaration.
            add(graph_header.group("root"))
            continue
        edge = EDGE_RE.match(line)
        if edge:
            source, target = add(edge.group("source")), add(edge.group("target"))
            if source and target:
                edges.add((source, target))
            continue
        node = NODE_RE.match(line)
        if node and ":" in node.group("node"):
            add(node.group("node"))
    for entry in nodes.values():
        entry["annotations"] = sorted(entry["annotations"])
    return nodes, edges


def missing_poms(output: str, reactor_coordinates: dict[str, str]) -> list[dict]:
    found = []
    for match in MISSING_POM_RE.finditer(output):
        gav = f"{match.group('group')}:{match.group('artifact')}:{match.group('version')}"
        internal_module = reactor_coordinates.get(gav)
        found.append({
            "group_id": match.group("group"),
            "artifact_id": match.group("artifact"),
            "type": match.group("type"),
            "version": match.group("version"),
            "dependency_coordinate": gav,
            "is_internal_reactor_dependency": internal_module is not None,
            "reactor_module": internal_module,
            "resolution_status": "unresolved_missing_pom",
        })
    return found


def select_modules(poms: list[Path], requested: str | None) -> list[Path]:
    """Select reactor modules by artifactId, relative path, or full GAV.

    Every requested token must match exactly one discovered module. Ambiguous
    or unknown selectors fail closed rather than silently testing another set.
    """
    if not requested or not requested.strip():
        return poms
    wanted = [item.strip() for item in requested.split(",") if item.strip()]
    if not wanted:
        return poms
    selected: list[Path] = []
    used: set[Path] = set()
    for token in wanted:
        matches = [
            pom for pom in poms
            if token in {
                module_selector(poms[0], pom),
                module_coordinates(pom),
                module_coordinates(pom).split(":")[1],
            }
        ]
        if len(matches) != 1:
            raise ValueError(
                f"Module selector {token!r} matched {len(matches)} modules; "
                "use an exact artifactId, reactor-relative path, or GAV"
            )
        if matches[0] in used:
            raise ValueError(f"Duplicate module selector: {token}")
        used.add(matches[0])
        selected.append(matches[0])
    return selected


def module_root_coordinate(module_pom: Path) -> str:
    """Return Maven's root G:A:P:V coordinate (root nodes have no scope)."""
    gav = module_coordinates(module_pom).split(":")
    pom_root = ET.parse(module_pom).getroot()
    packaging = (pom_root.findtext("m:packaging", default="jar", namespaces=POM_NS) or "jar").strip()
    return f"{gav[0]}:{gav[1]}:{packaging}:{gav[2]}"


def resolve_module(root_pom: Path, module_pom: Path, output_dir: Path,
                   mvn: str, timeout: int, reactor_coordinates: dict[str, str]) -> dict:
    module = module_coordinates(module_pom)
    selector = module_selector(root_pom, module_pom)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", module)
    dot_path = output_dir / f"{safe_name}.dot"
    command = command_for_module(root_pom, selector, dot_path, mvn)
    print(f"[RESOLVER] Module: {module}", flush=True)
    print(f"[RESOLVER] Reactor selector: {selector}", flush=True)
    print(f"[RESOLVER] Command: {' '.join(command)}", flush=True)
    started = time.monotonic()
    try:
        completed = subprocess.run(command, cwd=root_pom.parent, timeout=timeout,
                                   check=False, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Maven timed out for {module} after {timeout}s") from exc
    elapsed = round(time.monotonic() - started, 2)
    # Preserve complete Maven output in the Actions log after each module.
    print(completed.stdout or "", end="", flush=True)
    if completed.returncode:
        raise RuntimeError(f"dependency:tree failed for {module}; exit={completed.returncode}")
    # Maven runs the goal for the selected module and its upstream reactor
    # prerequisites. Read only the selected module's project-local DOT file.
    module_dot = module_pom.parent / "target" / "eosa-dependency-tree.dot"
    if not module_dot.is_file():
        raise RuntimeError(
            f"Maven did not create selected-module DOT output: {module_dot}; "
            "check Maven outputFile interpolation and reactor selection"
        )
    dot_path.write_text(module_dot.read_text(encoding="utf-8", errors="replace"),
                        encoding="utf-8")
    nodes, edges = parse_dot_normalized(dot_path.read_text(encoding="utf-8", errors="replace"))
    if not nodes:
        raise RuntimeError(f"dependency:tree produced an empty graph for {module}")
    # Maven DOT declares the selected project as G:A:P:V, without a scope.
    # Keep that root as a first-class node so every edge endpoint is present.
    root_coordinate = module_root_coordinate(module_pom)
    nodes.setdefault(root_coordinate, {
        "coordinate": root_coordinate, "omitted_occurrences": 0,
        "annotations": set(),
    })
    missing = missing_poms(completed.stdout or "", reactor_coordinates)
    # Preserve node metadata as JSON-safe records. Returning only coordinate
    # strings here caused collect() to call .items() on a list during merge.
    node_records = [
        {
            "coordinate": coordinate,
            "omitted_occurrences": details["omitted_occurrences"],
            "annotations": sorted(details["annotations"]),
        }
        for coordinate, details in sorted(nodes.items())
    ]
    return {
        "module": module, "module_selector": selector, "pom": str(module_pom),
        "dot_file": dot_path.name, "nodes": node_records,
        "edges": [{"from": a, "to": b} for a, b in sorted(edges)],
        "node_count": len(node_records), "edge_count": len(edges),
        "missing_poms": missing, "elapsed_seconds": elapsed,
    }


def aggregate_node_records(module_results: list[dict]) -> tuple[dict[str, dict], dict[str, set[str]]]:
    """Merge JSON-safe per-module node records without losing metadata."""
    all_nodes: dict[str, dict] = {}
    node_modules: dict[str, set[str]] = defaultdict(set)
    for result in module_results:
        for details in result["nodes"]:
            coordinate = details["coordinate"]
            node_modules[coordinate].add(result["module"])
            current = all_nodes.setdefault(coordinate, {
                "coordinate": coordinate, "omitted_occurrences": 0,
                "annotations": set(),
            })
            current["omitted_occurrences"] += details["omitted_occurrences"]
            current["annotations"].update(details["annotations"])
    return all_nodes, node_modules


def collect(root_pom: Path, output_dir: Path, mvn: str = "mvn",
            timeout: int = 600, max_modules: int = 10,
            requested_modules: str | None = None) -> dict:
    root_pom = root_pom.resolve()
    if not root_pom.is_file():
        raise FileNotFoundError(f"Root POM not found: {root_pom}")
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    poms = discover_poms(root_pom)
    selected = select_modules(poms, requested_modules)
    reactor_coordinates = {}
    for pom in poms:
        coordinate = module_coordinates(pom)
        parts = coordinate.split(":")
        if len(parts) == 3:
            reactor_coordinates[f"{parts[0]}:{parts[1]}:{parts[2]}"] = coordinate
    if requested_modules and requested_modules.strip():
        # Explicit module selection takes precedence over the bounded sample.
        pass
    else:
        selected = poms[:max_modules] if max_modules > 0 else poms
    results, failures = [], []
    for index, pom in enumerate(selected, 1):
        try:
            results.append(resolve_module(root_pom, pom, output_dir, mvn,
                                          timeout, reactor_coordinates))
        except Exception as exc:
            failures.append({"pom": str(pom), "error": str(exc)})
            print(f"[RESOLVER] FAILED {pom}: {exc}", file=sys.stderr, flush=True)
        progress = {
            "schema_version": "1.1-reactor-transitive",
            "status": "incomplete", "modules_discovered": len(poms),
            "modules_selected": len(selected), "modules_processed": index,
            "modules_resolved": len(results), "modules_failed": len(failures),
            "failures": failures,
        }
        (output_dir / "resolver-progress.json").write_text(
            json.dumps(progress, indent=2) + "\n", encoding="utf-8")
        print(f"[RESOLVER] Progress {index}/{len(selected)}; "
              f"resolved={len(results)}; failed={len(failures)}", flush=True)

    all_nodes, node_modules = aggregate_node_records(results)
    all_edges: set[tuple[str, str]] = set()
    unresolved_internal: dict[str, dict] = {}
    for result in results:
        for edge in result["edges"]:
            all_edges.add((edge["from"], edge["to"]))
        for missing in result["missing_poms"]:
            if missing["is_internal_reactor_dependency"]:
                unresolved_internal[missing["dependency_coordinate"]] = missing

    nodes = []
    for coordinate in sorted(all_nodes):
        details = all_nodes[coordinate]
        parts = coordinate.split(":")
        node = {
            "raw": coordinate, "group_id": parts[0], "artifact_id": parts[1],
            "type": parts[2] if len(parts) > 2 else None,
            "classifier": None, "version": None, "scope": None,
            "declared_in_modules": sorted(node_modules[coordinate]),
            "omitted_occurrences": details["omitted_occurrences"],
            "annotations": sorted(details["annotations"]),
        }
        if len(parts) == 4:
            # Maven DOT root coordinates use G:A:T:V (no dependency scope).
            node["version"] = parts[3]
        elif len(parts) == 5:
            node["version"], node["scope"] = parts[3:5]
        elif len(parts) >= 6:
            node["classifier"], node["version"], node["scope"] = parts[3:6]
        nodes.append(node)

    unresolved = sorted(unresolved_internal.values(), key=lambda x: x["dependency_coordinate"])
    status = "complete" if not failures and len(selected) == len(poms) and not unresolved else "incomplete"
    graph = {
        "schema_version": "1.1-reactor-transitive",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root_pom": str(root_pom), "maven_dependency_plugin": "3.8.1",
        "resolution_mode": "root-reactor-selected-module",
        "modules_discovered": len(poms), "modules_selected": len(selected),
        "selected_module_selectors": [module_selector(root_pom, p) for p in selected],
        "modules_resolved": len(results), "modules_failed": len(failures),
        "collection_status": status,
        "resolution_completeness": {
            "status": "incomplete" if unresolved else "no_internal_missing_pom_warnings",
            "unresolved_internal_reactor_dependencies": unresolved,
            "unresolved_internal_reactor_dependency_count": len(unresolved),
            "note": "Absence of missing-POM warnings is not by itself proof of complete reactor resolution; validate against representative module dependencies and an independent Maven invocation.",
        },
        "summary": {"unique_nodes": len(nodes), "unique_edges": len(all_edges),
                    "module_graphs": len(results)},
        "nodes": nodes,
        "edges": [{"from": a, "to": b} for a, b in sorted(all_edges)],
        "module_results": results, "failures": failures,
        "limitations": [
            "Maven Dependency Plugin uses Maven Resolver; this is not a custom standalone Resolver.",
            "Maven warning detection records missing POMs; it cannot prove every possible resolution failure is represented by a warning.",
            "A bounded module sample is incomplete and must not be consumed as a full-repository assurance result.",
            "Profiles, settings, mirrors, JDK, Maven version and command-line options affect the graph.",
            "Resolved dependencies do not prove vulnerable code is reachable or exploitable.",
            "Run untrusted POM model building in an isolated credential-free runner.",
        ],
    }
    canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    graph["graph_sha256"] = hashlib.sha256(canonical).hexdigest()
    (output_dir / "transitive-dependency-graph.json").write_text(
        json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    return graph


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pom", default="pom.xml")
    parser.add_argument("--output-dir", default="transitive-dependency-graph")
    parser.add_argument("--maven", default="mvn")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--max-modules", type=int, default=10,
                        help="Maximum modules; 0 means all (ignored when --modules is set)")
    parser.add_argument("--modules", default=None,
                        help="Comma-separated exact module artifactIds, reactor-relative paths, or GAVs")
    args = parser.parse_args()
    try:
        graph = collect(Path(args.pom), Path(args.output_dir), args.maven,
                        args.timeout, args.max_modules, args.modules)
        print(f"Resolved modules: {graph['modules_resolved']}/{graph['modules_selected']}")
        print(f"Unique nodes: {graph['summary']['unique_nodes']}")
        print(f"Unique edges: {graph['summary']['unique_edges']}")
        print("Unresolved internal reactor dependencies: "
              f"{graph['resolution_completeness']['unresolved_internal_reactor_dependency_count']}")
        print(f"Status: {graph['collection_status']}")
        return 2 if graph["modules_failed"] or graph["resolution_completeness"]["unresolved_internal_reactor_dependency_count"] else 0
    except Exception as exc:
        print(f"Transitive dependency resolution failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
