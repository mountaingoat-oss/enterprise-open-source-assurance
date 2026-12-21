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
from contextlib import contextmanager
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

# Retry only failures that are plausibly transient repository/network faults.
# The delays are deliberately bounded so a persistently unhealthy repository
# does not stall a resolver batch indefinitely.
MAVEN_MAX_ATTEMPTS = 4
MAVEN_RETRY_DELAYS_SECONDS = (10, 20, 40)
TRANSIENT_MAVEN_FAILURE_RE = re.compile(
    r"(?:status code:\\s*(?:429|5\\d\\d)|"
    r"HTTP response code:\\s*(?:429|5\\d\\d)|"
    r"too many requests|service unavailable|bad gateway|gateway timeout|"
    r"connection reset|connection refused|connection timed out|read timed out|"
    r"connect timed out|unknownhostexception|temporarily unavailable)",
    re.IGNORECASE,
)


def is_transient_maven_failure(output: str) -> bool:
    """Return True only for recognizable transient repository/network errors."""
    return bool(TRANSIENT_MAVEN_FAILURE_RE.search(output or ""))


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
    """Return a Maven coordinate and its occurrence-level mediation metadata."""
    value = label.strip()
    omitted_prefix = value.startswith("(")
    if omitted_prefix:
        value = value[1:].strip()
    annotations: list[str] = []
    # Maven emits both parenthesized and dash-prefixed annotations in DOT.
    cut_points = [p for p in (value.find(" ("), value.find(" - ")) if p >= 0]
    if cut_points:
        cut = min(cut_points)
        annotations.append(value[cut:].strip())
        value = value[:cut].strip()
    omitted = omitted_prefix or any(
        re.search(r"omitted\s+for\s+(?:duplicate|conflict)", item, re.I)
        for item in annotations
    )
    return value.strip(), omitted, annotations


def _omission_reason(annotations: list[str]) -> str | None:
    for annotation in annotations:
        match = re.search(
            r"omitted\s+for\s+(duplicate|conflict)(?:\s+with\s+(.+))?",
            annotation, re.I,
        )
        if match:
            reason = match.group(1).lower()
            return reason if not match.group(2) else f"{reason}: {match.group(2).rstrip(')')}"
    return "unspecified" if annotations and any(
        "omitted" in item.lower() for item in annotations
    ) else None


def parse_dot_normalized(dot_text: str) -> tuple[dict[str, dict], list[dict]]:
    """Parse DOT without collapsing selected and omitted edge occurrences."""
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def add(label: str) -> tuple[str, bool, list[str]]:
        coordinate, omitted, annotations = normalize_dot_label(label)
        if not coordinate or coordinate.count(":") < 3:
            return coordinate, omitted, annotations
        entry = nodes.setdefault(coordinate, {
            "coordinate": coordinate, "omitted_occurrences": 0,
            "annotations": set(),
        })
        if omitted:
            entry["omitted_occurrences"] += 1
        entry["annotations"].update(annotations)
        return coordinate, omitted, annotations

    for line in dot_text.splitlines():
        graph_header = DIGRAPH_RE.match(line)
        if graph_header:
            # Maven encodes the selected project root in the digraph name.
            add(graph_header.group("root"))
            continue
        edge = EDGE_RE.match(line)
        if edge:
            source, source_omitted, source_annotations = add(edge.group("source"))
            target, target_omitted, target_annotations = add(edge.group("target"))
            if source and target:
                annotations = sorted(set(source_annotations + target_annotations))
                omitted = source_omitted or target_omitted
                edges.append({
                    "from": source,
                    "to": target,
                    "resolution_status": "omitted" if omitted else "selected",
                    "omission_reason": _omission_reason(annotations) if omitted else None,
                    "annotations": annotations,
                })
            continue
        node = NODE_RE.match(line)
        if node and ":" in node.group("node"):
            add(node.group("node"))
    for entry in nodes.values():
        entry["annotations"] = sorted(entry["annotations"])
    return nodes, edges


def selected_dependency_edges(graph: dict) -> list[dict]:
    """Return only edges Maven selected; omitted occurrences remain diagnostic."""
    return [
        edge for edge in graph.get("edges", [])
        if edge.get("resolution_status", "selected") == "selected"
    ]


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



def _children(element: ET.Element, name: str) -> list[ET.Element]:
    """Return direct XML children by local tag name, namespace-independent."""
    return [child for child in list(element)
            if child.tag.rsplit("}", 1)[-1] == name]


@contextmanager
def without_maven_plugin_dependencies(poms: list[Path]):
    """Temporarily remove build-plugin dependencies while collecting project deps.

    Plugin dependencies are not application dependencies. Maven nevertheless
    resolves them while constructing project plugin realms; this can make a
    metadata-only dependency:tree fail when a plugin depends on reactor-built
    artifacts (for example NiFi's assembly ZIP and NARs). Remove only
    <build>/<plugins>/<plugin>/<dependencies> and pluginManagement equivalents.
    Project <dependencies>, dependencyManagement, profiles and parent models
    remain intact. Every POM is restored byte-for-byte, including on failure.
    """
    originals: dict[Path, bytes] = {}
    removed = 0
    try:
        for pom in poms:
            original = pom.read_bytes()
            try:
                root = ET.fromstring(original)
            except ET.ParseError:
                continue

            builds = _children(root, "build")
            for profiles in _children(root, "profiles"):
                for profile in _children(profiles, "profile"):
                    builds.extend(_children(profile, "build"))

            changed = False
            for build in builds:
                plugin_containers = _children(build, "plugins")
                for management in _children(build, "pluginManagement"):
                    plugin_containers.extend(_children(management, "plugins"))
                for plugins in plugin_containers:
                    for plugin in _children(plugins, "plugin"):
                        for dependencies in _children(plugin, "dependencies"):
                            plugin.remove(dependencies)
                            removed += 1
                            changed = True

            if changed:
                originals[pom] = original
                # ElementTree otherwise invents an ns0 prefix for Maven's
                # default namespace. Maven's model reader expects the POM
                # root element in the default namespace (<project ...>).
                namespace = root.tag[1:].split("}", 1)[0] if root.tag.startswith("{") else ""
                if namespace:
                    ET.register_namespace("", namespace)
                ET.ElementTree(root).write(
                    pom, encoding="utf-8", xml_declaration=True
                )
        yield removed
    finally:
        for pom, original in originals.items():
            pom.write_bytes(original)



GRADLE_TELEMETRY_EXTENSIONS = {
    ("com.gradle", "develocity-maven-extension"),
    ("com.gradle", "common-custom-user-data-maven-extension"),
}


@contextmanager
def without_maven_telemetry_extensions(root_pom: Path):
    """Temporarily remove NiFi's Gradle telemetry core extensions.

    Maven core extensions are loaded from .mvn/extensions.xml before project
    POM processing. Removing build-plugin dependencies from POMs cannot stop
    these extensions from being resolved. Disable only the known Gradle
    telemetry extensions while collecting the dependency graph; retain any
    unrelated core extensions. Restore the original file byte-for-byte even
    when Maven resolution raises or is interrupted by Python-level errors.
    """
    extensions_file = root_pom.parent / ".mvn" / "extensions.xml"
    if not extensions_file.is_file():
        yield 0
        return

    original = extensions_file.read_bytes()
    try:
        root = ET.fromstring(original)
    except ET.ParseError as exc:
        raise RuntimeError(
            f"Cannot safely inspect Maven core extensions file: {extensions_file}: {exc}"
        ) from exc

    removed = 0
    for extension in list(root):
        if extension.tag.rsplit("}", 1)[-1] != "extension":
            continue
        group_id = next((child.text or "").strip() for child in list(extension)
                        if child.tag.rsplit("}", 1)[-1] == "groupId")
        artifact_id = next((child.text or "").strip() for child in list(extension)
                           if child.tag.rsplit("}", 1)[-1] == "artifactId")
        if (group_id, artifact_id) in GRADLE_TELEMETRY_EXTENSIONS:
            root.remove(extension)
            removed += 1

    if not removed:
        yield 0
        return

    namespace = root.tag[1:].split("}", 1)[0] if root.tag.startswith("{") else ""
    if namespace:
        ET.register_namespace("", namespace)
    try:
        ET.ElementTree(root).write(extensions_file, encoding="utf-8", xml_declaration=True)
        yield removed
    finally:
        extensions_file.write_bytes(original)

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
    completed = None
    for attempt in range(1, MAVEN_MAX_ATTEMPTS + 1):
        attempt_command = list(command)
        if attempt > 1:
            # Maven may cache a failed artifact lookup in *.lastUpdated files.
            # -U forces it to re-check releases/snapshots on each retry.
            attempt_command.insert(2, "-U")
            delay = MAVEN_RETRY_DELAYS_SECONDS[attempt - 2]
            print(
                f"[RESOLVER] Transient Maven failure for {module}; "
                f"retrying attempt {attempt}/{MAVEN_MAX_ATTEMPTS} "
                f"after {delay}s with -U",
                flush=True,
            )
            time.sleep(delay)
        try:
            completed = subprocess.run(
                attempt_command, cwd=root_pom.parent, timeout=timeout,
                check=False, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Maven timed out for {module} after {timeout}s") from exc

        # Preserve every attempt's complete output in the Actions log.
        print(
            f"[RESOLVER] Maven attempt {attempt}/{MAVEN_MAX_ATTEMPTS} "
            f"for {module}; exit={completed.returncode}",
            flush=True,
        )
        print(completed.stdout or "", end="", flush=True)
        if completed.returncode == 0:
            break
        if attempt == MAVEN_MAX_ATTEMPTS or not is_transient_maven_failure(
            completed.stdout or ""
        ):
            break

    elapsed = round(time.monotonic() - started, 2)
    if completed is None or completed.returncode:
        exit_code = "unknown" if completed is None else completed.returncode
        raise RuntimeError(
            f"dependency:tree failed for {module}; exit={exit_code}; "
            f"attempts={attempt}"
        )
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
        "edges": [
            {**edge, "occurrence_index": index}
            for index, edge in enumerate(edges)
        ],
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
    # Plugin dependencies are unrelated to the application dependency graph.
    # Sanitize the reactor once for the whole collection, not once per module.
    with without_maven_telemetry_extensions(root_pom) as telemetry_extensions, without_maven_plugin_dependencies(poms) as stripped:
        if telemetry_extensions:
            print(f"[RESOLVER] Temporarily disabled {telemetry_extensions} "
                  "Gradle Maven core telemetry extension(s); these are not "
                  "project dependencies", flush=True)
        if stripped:
            print(f"[RESOLVER] Temporarily excluded {stripped} build-plugin "
                  "dependency block(s); these are not project dependencies",
                  flush=True)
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
    all_edges: list[dict] = []
    unresolved_internal: dict[str, dict] = {}
    for result in results:
        for edge in result["edges"]:
            all_edges.append({**edge, "module": result["module"], "module_selector": result["module_selector"]})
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
        "schema_version": "1.2-reactor-transitive-occurrences",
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
        "summary": {
            "unique_nodes": len(nodes),
            "unique_edges": len({(e["from"], e["to"], e.get("resolution_status", "selected")) for e in all_edges}),
            "selected_edge_occurrences": sum(e.get("resolution_status", "selected") == "selected" for e in all_edges),
            "omitted_edge_occurrences": sum(e.get("resolution_status") == "omitted" for e in all_edges),
            "module_graphs": len(results),
        },
        "nodes": nodes,
        "edges": all_edges,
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
