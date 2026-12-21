#!/usr/bin/env python3
"""Collect a module-aware Maven dependency graph using the Maven Dependency Plugin.

This deliberately resolves dependency metadata only. It does not invoke NiFi's
compile/test/package lifecycle or execute application code.
"""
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


PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree"
EDGE_RE = re.compile(r'^\s*"(?P<source>.+?)"\s*->\s*"(?P<target>.+?)"')
NODE_RE = re.compile(r'^\s*"(?P<node>.+?)"\s*;?\s*$')
NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def text(element: ET.Element | None) -> str | None:
    if element is None or element.text is None:
        return None
    value = element.text.strip()
    return value or None


def interpolate(value: str | None, properties: dict[str, str]) -> str | None:
    if value is None:
        return None
    # Resolve only simple, locally declared properties. Leave unresolved values
    # visible rather than silently manufacturing a coordinate.
    for _ in range(10):
        match = re.search(r"\$\{([^}]+)\}", value)
        if not match:
            break
        replacement = properties.get(match.group(1))
        if replacement is None:
            break
        value = value[:match.start()] + replacement + value[match.end():]
    return value


def module_coordinates(pom: Path) -> str:
    root = ET.parse(pom).getroot()
    props = {
        item.tag.split("}", 1)[-1]: (item.text or "").strip()
        for item in root.findall("m:properties/*", NS)
    }
    group = text(root.find("m:groupId", NS))
    artifact = text(root.find("m:artifactId", NS)) or pom.parent.name
    version = text(root.find("m:version", NS))
    parent = root.find("m:parent", NS)
    if parent is not None:
        group = group or text(parent.find("m:groupId", NS))
        version = version or text(parent.find("m:version", NS))
    group = interpolate(group, props) or "unknown"
    version = interpolate(version, props) or "unknown"
    return f"{group}:{artifact}:{version}"


def discover_poms(root_pom: Path) -> list[Path]:
    """Walk declared reactor modules; avoid scanning arbitrary nested POMs."""
    found: list[Path] = []
    visited: set[Path] = set()

    def visit(pom: Path) -> None:
        pom = pom.resolve()
        if pom in visited or not pom.is_file():
            return
        visited.add(pom)
        found.append(pom)
        try:
            root = ET.parse(pom).getroot()
        except ET.ParseError as exc:
            raise ValueError(f"Invalid Maven POM {pom}: {exc}") from exc
        for module in root.findall("m:modules/m:module", NS):
            relative = (module.text or "").strip()
            if relative:
                candidate = (pom.parent / relative).resolve()
                child = candidate if candidate.name == "pom.xml" else candidate / "pom.xml"
                visit(child)

    visit(root_pom)
    return found


def parse_coordinate(raw: str) -> dict:
    parts = raw.strip().split(":")
    result = {"raw": raw.strip(), "group_id": None, "artifact_id": None,
              "type": None, "classifier": None, "version": None, "scope": None}
    if len(parts) >= 4:
        result["group_id"], result["artifact_id"], result["type"] = parts[:3]
        # Standard dependency-plugin graph node:
        # group:artifact:type:version:scope OR group:artifact:type:classifier:version:scope
        if len(parts) == 5:
            result["version"], result["scope"] = parts[3:]
        elif len(parts) >= 6:
            result["classifier"] = parts[3]
            result["version"], result["scope"] = parts[4:6]
    return result


def parse_dot(dot_text: str) -> tuple[set[str], set[tuple[str, str]]]:
    nodes: set[str] = set()
    edges: set[tuple[str, str]] = set()
    for line in dot_text.splitlines():
        edge = EDGE_RE.match(line)
        if edge:
            source, target = edge.group("source"), edge.group("target")
            nodes.update((source, target))
            edges.add((source, target))
            continue
        node = NODE_RE.match(line)
        if node and ":" in node.group("node"):
            nodes.add(node.group("node"))
    return nodes, edges


def run_module(pom: Path, output_dir: Path, mvn: str, timeout: int) -> dict:
    module = module_coordinates(pom)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", module)
    dot_path = output_dir / f"{safe_name}.dot"
    command = [
        mvn, "-B", "-ntp", "-N", "-f", str(pom),
        PLUGIN, "-DoutputType=dot", f"-DoutputFile={dot_path}",
        "-Dverbose",
    ]
    print("[MAVEN] Starting module: " + module, flush=True)
    print("[MAVEN] POM: " + str(pom), flush=True)
    started = time.monotonic()
    try:
        # Inherit stdout/stderr so Maven output streams into GitHub Actions.
        completed = subprocess.run(command, cwd=pom.parent, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - started, 2)
        raise RuntimeError("Maven timed out for " + str(pom) + " after " + str(elapsed) + "s") from exc
    elapsed = round(time.monotonic() - started, 2)
    print("[MAVEN] Finished module: " + module + "; exit=" + str(completed.returncode) + "; elapsed=" + str(elapsed) + "s", flush=True)
    if completed.returncode != 0:
        raise RuntimeError("Maven dependency graph failed for " + str(pom) + " (exit " + str(completed.returncode) + ")")
    if not dot_path.is_file():
        raise RuntimeError(f"Maven did not create expected DOT output: {dot_path}")
    nodes, edges = parse_dot(dot_path.read_text(encoding="utf-8", errors="replace"))
    return {
        "module": module,
        "pom": str(pom),
        "dot_file": dot_path.name,
        "nodes": nodes,
        "edges": edges,
        "elapsed_seconds": elapsed,
    }


def build_graph(root_pom: Path, output_dir: Path, mvn: str = "mvn",
                timeout: int = 600) -> dict:
    root_pom = root_pom.resolve()
    if not root_pom.is_file():
        raise FileNotFoundError(f"Root POM not found: {root_pom}")
    # Maven runs with each module directory as cwd. Resolve this once so
    # -DoutputFile always points to the same absolute workspace location.
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    poms = discover_poms(root_pom)
    modules, all_nodes, all_edges = [], set(), set()
    failures = []
    total = len(poms)
    for index, pom in enumerate(poms, start=1):
        print("\\n[EOSA] Module " + str(index) + "/" + str(total) + ": " + str(pom), flush=True)
        try:
            result = run_module(pom, output_dir, mvn, timeout)
            modules.append(result)
            all_nodes.update(result["nodes"])
            all_edges.update(result["edges"])
        except Exception as exc:
            failures.append({"pom": str(pom), "error": str(exc)})
            print("[EOSA] FAILED module " + str(index) + ": " + str(exc), file=sys.stderr, flush=True)
        checkpoint = {
            "schema_version": "1.1",
            "collection_status": "incomplete",
            "modules_discovered": total,
            "modules_processed": index,
            "modules_collected": len(modules),
            "modules_failed": len(failures),
            "last_processed_pom": str(pom),
            "failures": failures,
            "module_results": [
                {"module": item["module"], "pom": item["pom"],
                 "node_count": len(item["nodes"]), "edge_count": len(item["edges"]),
                 "elapsed_seconds": item["elapsed_seconds"], "dot_file": item["dot_file"]}
                for item in modules
            ],
        }
        (output_dir / "collection-progress.json").write_text(json.dumps(checkpoint, indent=2) + "\n", encoding="utf-8")
        print("[EOSA] Progress: " + str(index) + "/" + str(total) + " processed; collected=" + str(len(modules)) + "; failed=" + str(len(failures)), flush=True)
    node_modules: dict[str, set[str]] = defaultdict(set)
    for module in modules:
        for node in module["nodes"]:
            node_modules[node].add(module["module"])

    graph = {
        "schema_version": "1.1",
        "collection_status": "incomplete" if failures else "complete",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root_pom": str(root_pom),
        "maven_dependency_plugin": "3.8.1",
        "collection_mode": "per-reactor-module",
        "modules_discovered": len(poms),
        "modules_processed": len(poms),
        "modules_collected": len(modules),
        "modules_failed": len(failures),
        "nodes": [
            {**parse_coordinate(raw), "declared_in_modules": sorted(node_modules[raw])}
            for raw in sorted(all_nodes)
        ],
        "edges": [
            {"from": source, "to": target}
            for source, target in sorted(all_edges)
        ],
        "module_results": [
            {
                "module": item["module"],
                "module_selector": Path(item["pom"]).parent.resolve().relative_to(root_pom.parent).as_posix() or ".",
                "pom": item["pom"],
                "dot_file": item["dot_file"],
                "node_count": len(item["nodes"]),
                "edge_count": len(item["edges"]),
                "elapsed_seconds": item["elapsed_seconds"],
                "nodes": [
                    {"coordinate": raw, **parse_coordinate(raw)}
                    for raw in sorted(item["nodes"])
                ],
                "edges": [
                    {
                        "from": source,
                        "to": target,
                        "occurrence_index": index,
                        "resolution_status": "selected"
                    }
                    for index, (source, target) in enumerate(sorted(item["edges"]))
                ],
            }
            for item in modules
        ],
        "failures": failures,
        "limitations": [
            "This is the Maven-resolved dependency tree for the selected Maven invocation, not a proof of runtime reachability.",
            "Maven profiles, properties, settings, mirrors, JDK and command-line flags can change the resolved graph.",
            "The graph records dependency-plugin output; it does not infer vulnerability applicability.",
            "A failed module is an incomplete graph and must not be treated as a clean result.",
            "Maven project model extensions may be loaded while Maven reads the POM; run against untrusted source in an isolated, credential-free runner."
        ],
    }
    canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    graph["graph_sha256"] = hashlib.sha256(canonical).hexdigest()
    return graph


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pom", default="pom.xml", help="Root reactor POM")
    parser.add_argument("--output-dir", default="dependency-graph")
    parser.add_argument("--maven", default="mvn")
    parser.add_argument("--timeout", type=int, default=600,
                        help="Timeout in seconds for each module")
    args = parser.parse_args()
    try:
        graph = build_graph(Path(args.pom), Path(args.output_dir),
                            args.maven, args.timeout)
        output = Path(args.output_dir) / "dependency-graph.json"
        output.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
        print(f"Modules: {graph['modules_collected']}/{graph['modules_discovered']}")
        print(f"Nodes: {len(graph['nodes'])}; edges: {len(graph['edges'])}")
        print(f"Graph SHA-256: {graph['graph_sha256']}")
        print(f"Output: {output}")
        if graph["modules_failed"]:
            print(f"ERROR: {graph['modules_failed']} module(s) failed; graph is incomplete.",
                  file=sys.stderr)
            return 2
        return 0
    except Exception as exc:
        print(f"Dependency graph collection failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
