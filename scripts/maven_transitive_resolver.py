#!/usr/bin/env python3
"""Resolve transitive Maven dependencies in the context of the full reactor.

Unlike the earlier per-POM collector, this invokes Maven from the root reactor
and selects one module with -pl. Maven therefore constructs the reactor model
and can use its reactor workspace reader for inter-module dependencies. No
install/compile/test/package lifecycle phase is invoked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

try:
    from scripts.maven_dependency_graph import (
        discover_poms, module_coordinates, parse_coordinate, parse_dot,
    )
except ImportError:
    from maven_dependency_graph import (
        discover_poms, module_coordinates, parse_coordinate, parse_dot,
    )

PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree"


def module_selector(root_pom: Path, module_pom: Path) -> str:
    """Return a Maven -pl selector relative to the root reactor directory."""
    relative = module_pom.parent.relative_to(root_pom.parent)
    return relative.as_posix() if relative.parts else "."


def command_for_module(root_pom: Path, selector: str, dot_path: Path,
                       mvn: str = "mvn") -> list[str]:
    return [
        mvn, "-B", "-ntp", "-f", str(root_pom),
        "-pl", selector,
        PLUGIN,
        "-DoutputType=dot",
        f"-DoutputFile={dot_path.resolve()}",
        "-Dverbose",
    ]


def resolve_module(root_pom: Path, module_pom: Path, output_dir: Path,
                   mvn: str, timeout: int) -> dict:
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
        result = subprocess.run(command, cwd=root_pom.parent, timeout=timeout,
                                check=False)
    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - started, 2)
        raise RuntimeError(f"Maven timed out after {elapsed}s for {module}") from exc
    elapsed = round(time.monotonic() - started, 2)
    if result.returncode:
        raise RuntimeError(f"dependency:tree failed for {module}; exit={result.returncode}")
    if not dot_path.is_file():
        raise RuntimeError(f"Maven did not create DOT output for {module}: {dot_path}")

    raw = dot_path.read_text(encoding="utf-8", errors="replace")
    nodes, edges = parse_dot(raw)
    if not nodes:
        raise RuntimeError(f"dependency:tree produced an empty graph for {module}")
    return {
        "module": module,
        "module_selector": selector,
        "pom": str(module_pom),
        "dot_file": dot_path.name,
        "nodes": sorted(nodes),
        "edges": [{"from": source, "to": target}
                  for source, target in sorted(edges)],
        "node_count": len(nodes),
        "edge_count": len(edges),
        "elapsed_seconds": elapsed,
    }


def collect(root_pom: Path, output_dir: Path, mvn: str = "mvn",
            timeout: int = 600, max_modules: int = 10) -> dict:
    root_pom = root_pom.resolve()
    if not root_pom.is_file():
        raise FileNotFoundError(f"Root POM not found: {root_pom}")
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    poms = discover_poms(root_pom)
    selected = poms[:max_modules] if max_modules > 0 else poms
    results, failures = [], []

    for index, pom in enumerate(selected, 1):
        try:
            result = resolve_module(root_pom, pom, output_dir, mvn, timeout)
            results.append(result)
        except Exception as exc:
            failure = {"pom": str(pom), "error": str(exc)}
            failures.append(failure)
            print(f"[RESOLVER] FAILED {pom}: {exc}", file=sys.stderr, flush=True)

        progress = {
            "schema_version": "1.0-reactor-transitive",
            "status": "incomplete",
            "modules_discovered": len(poms),
            "modules_selected": len(selected),
            "modules_processed": index,
            "modules_resolved": len(results),
            "modules_failed": len(failures),
            "failures": failures,
        }
        (output_dir / "resolver-progress.json").write_text(
            json.dumps(progress, indent=2) + "\n", encoding="utf-8")
        print(f"[RESOLVER] Progress {index}/{len(selected)}; "
              f"resolved={len(results)}; failed={len(failures)}", flush=True)

    all_nodes: set[str] = set()
    all_edges: set[tuple[str, str]] = set()
    node_modules: dict[str, set[str]] = defaultdict(set)
    for result in results:
        for node in result["nodes"]:
            all_nodes.add(node)
            node_modules[node].add(result["module"])
        for edge in result["edges"]:
            all_edges.add((edge["from"], edge["to"]))

    graph = {
        "schema_version": "1.0-reactor-transitive",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root_pom": str(root_pom),
        "maven_dependency_plugin": "3.8.1",
        "resolution_mode": "root-reactor-selected-module",
        "modules_discovered": len(poms),
        "modules_selected": len(selected),
        "modules_resolved": len(results),
        "modules_failed": len(failures),
        "collection_status": (
            "complete" if not failures and len(selected) == len(poms)
            else "incomplete"
        ),
        "summary": {
            "unique_nodes": len(all_nodes),
            "unique_edges": len(all_edges),
            "module_graphs": len(results),
        },
        "nodes": [
            {**parse_coordinate(raw),
             "declared_in_modules": sorted(node_modules[raw])}
            for raw in sorted(all_nodes)
        ],
        "edges": [{"from": source, "to": target}
                  for source, target in sorted(all_edges)],
        "module_results": results,
        "failures": failures,
        "limitations": [
            "Resolution uses Maven Dependency Plugin backed by Maven Resolver; it is not a custom Resolver implementation.",
            "The root reactor is loaded for each selected module so Maven can use reactor workspace resolution; internal reactor dependency behavior must be validated against NiFi.",
            "A bounded module sample is incomplete and must not be used as a full-repository assurance result.",
            "Maven profiles, settings, mirrors, JDK, extensions and command-line flags affect the resolved graph.",
            "A resolved dependency is not proof that vulnerable code is reachable or exploitable.",
            "Maven POM extensions may load during model building; use an isolated credential-free runner.",
        ],
    }
    canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    graph["graph_sha256"] = hashlib.sha256(canonical).hexdigest()
    (output_dir / "transitive-dependency-graph.json").write_text(
        json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    return graph


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pom", default="pom.xml", help="Root reactor POM")
    parser.add_argument("--output-dir", default="transitive-dependency-graph")
    parser.add_argument("--maven", default="mvn")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--max-modules", type=int, default=10,
                        help="Maximum modules to resolve; 0 means all")
    args = parser.parse_args()
    try:
        graph = collect(Path(args.pom), Path(args.output_dir), args.maven,
                        args.timeout, args.max_modules)
        print(f"Resolved modules: {graph['modules_resolved']}/{graph['modules_selected']}")
        print(f"Unique nodes: {graph['summary']['unique_nodes']}")
        print(f"Unique edges: {graph['summary']['unique_edges']}")
        print(f"Status: {graph['collection_status']}")
        return 2 if graph["modules_failed"] else 0
    except Exception as exc:
        print(f"Transitive dependency resolution failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
