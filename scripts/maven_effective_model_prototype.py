#!/usr/bin/env python3
"""Extract Maven effective models, direct dependencies, and dependency management.

This remains a model-extraction stage, not a transitive dependency resolver.
It invokes only Maven Help Plugin's help:effective-pom goal for selected POMs;
it does not invoke compile, test, package, install, or deploy lifecycle phases.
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
from datetime import datetime, timezone
from pathlib import Path

try:
    from scripts.maven_dependency_graph import discover_poms
except ImportError:
    from maven_dependency_graph import discover_poms

HELP_PLUGIN = "org.apache.maven.plugins:maven-help-plugin:3.5.1:effective-pom"
NS = {"m": "http://maven.apache.org/POM/4.0.0"}
UNRESOLVED = re.compile(r"\\$\\{[^}]+\\}")


def value(parent: ET.Element, name: str) -> str | None:
    node = parent.find(f"m:{name}", NS)
    if node is None or node.text is None:
        return None
    result = node.text.strip()
    return result or None


def dependency_key(group: str | None, artifact: str | None,
                   dep_type: str | None = None,
                   classifier: str | None = None) -> str:
    if not group or not artifact:
        raise ValueError(f"Incomplete Maven dependency identity: {group}:{artifact}")
    parts = [group, artifact, dep_type or "jar"]
    if classifier:
        parts.append(classifier)
    return ":".join(parts)


def coordinate(group: str | None, artifact: str | None,
               version: str | None, dep_type: str | None = None,
               classifier: str | None = None) -> str | None:
    if not version:
        return None
    return f"{dependency_key(group, artifact, dep_type, classifier)}:{version}"


def check_unresolved(fields: dict, context: str) -> None:
    unresolved = {key: item for key, item in fields.items()
                  if isinstance(item, str) and UNRESOLVED.search(item)}
    if unresolved:
        raise ValueError(f"Unresolved Maven properties in {context}: {unresolved}")


def parse_exclusions(parent: ET.Element) -> list[dict]:
    result = []
    for exclusion in parent.findall("m:exclusions/m:exclusion", NS):
        group = value(exclusion, "groupId")
        artifact = value(exclusion, "artifactId")
        fields = {"group_id": group, "artifact_id": artifact}
        check_unresolved(fields, "dependency exclusion")
        if not group or not artifact:
            raise ValueError(f"Incomplete Maven exclusion: {fields}")
        result.append(fields)
    return result


def parse_dependency(dep: ET.Element, *, managed: bool = False) -> dict:
    fields = {
        "group_id": value(dep, "groupId"),
        "artifact_id": value(dep, "artifactId"),
        "version": value(dep, "version"),
        "type": value(dep, "type") or "jar",
        "classifier": value(dep, "classifier"),
        "scope": value(dep, "scope") or ("compile" if not managed else None),
        "optional": (value(dep, "optional") or "false").lower() == "true",
        "exclusions": parse_exclusions(dep),
    }
    check_unresolved(fields, "dependency declaration")
    key = dependency_key(fields["group_id"], fields["artifact_id"],
                         fields["type"], fields["classifier"])
    return {
        "key": key,
        "coordinate": coordinate(fields["group_id"], fields["artifact_id"],
                                 fields["version"], fields["type"],
                                 fields["classifier"]),
        **fields,
        "imported_bom": fields["type"] == "pom" and fields["scope"] == "import",
    }


def parse_effective_pom(path: Path) -> dict:
    root = ET.parse(path).getroot()
    group = value(root, "groupId")
    artifact = value(root, "artifactId")
    version = value(root, "version")
    packaging = value(root, "packaging") or "jar"
    project_coordinate = coordinate(group, artifact, version, packaging)
    if not project_coordinate:
        raise ValueError(f"Incomplete effective project coordinate in {path}")

    dependencies = [
        parse_dependency(dep)
        for dep in root.findall("m:dependencies/m:dependency", NS)
    ]
    managed_dependencies = [
        parse_dependency(dep, managed=True)
        for dep in root.findall(
            "m:dependencyManagement/m:dependencies/m:dependency", NS
        )
    ]

    # Keep all management declarations. Maven's effective POM may contain
    # inherited and imported-BOM entries; collapsing them here would discard
    # provenance/order information needed by a later resolver.
    management_by_key: dict[str, list[dict]] = {}
    for managed in managed_dependencies:
        management_by_key.setdefault(managed["key"], []).append(managed)

    for dep in dependencies:
        candidates = management_by_key.get(dep["key"], [])
        # An effective POM normally materializes managed versions already.
        # Preserve the matching management declarations as evidence instead
        # of silently selecting one when multiple entries exist.
        dep["matching_management"] = candidates

    return {
        "project": project_coordinate,
        "group_id": group,
        "artifact_id": artifact,
        "version": version,
        "packaging": packaging,
        "dependencies": dependencies,
        "dependency_management": managed_dependencies,
        "dependency_management_count": len(managed_dependencies),
        "imported_boms": [item for item in managed_dependencies
                          if item["imported_bom"]],
    }


def resolve_effective_model(pom: Path, output_dir: Path, mvn: str,
                            timeout: int) -> dict:
    output = output_dir / (
        hashlib.sha256(str(pom).encode()).hexdigest()[:16] + ".effective-pom.xml"
    )
    command = [mvn, "-B", "-ntp", "-N", "-f", str(pom),
               HELP_PLUGIN, f"-Doutput={output}", "-Dverbose"]
    print(f"[MODEL] Resolving {pom}", flush=True)
    started = time.monotonic()
    result = subprocess.run(command, cwd=pom.parent, timeout=timeout, check=False)
    elapsed = round(time.monotonic() - started, 2)
    if result.returncode:
        raise RuntimeError(f"effective-pom failed for {pom}; exit={result.returncode}")
    if not output.is_file():
        raise RuntimeError(f"Maven did not create effective POM: {output}")
    model = parse_effective_pom(output)
    model.update({"pom": str(pom), "effective_pom_file": output.name,
                  "elapsed_seconds": elapsed})
    return model


def collect(root_pom: Path, output_dir: Path, mvn: str = "mvn",
            timeout: int = 180, max_modules: int = 10) -> dict:
    root_pom = root_pom.resolve()
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    poms = discover_poms(root_pom)
    selected = poms[:max_modules] if max_modules > 0 else poms
    models, failures = [], []
    for index, pom in enumerate(selected, 1):
        try:
            models.append(resolve_effective_model(pom, output_dir, mvn, timeout))
        except Exception as exc:
            failures.append({"pom": str(pom), "error": str(exc)})
        progress = {
            "status": "incomplete", "modules_discovered": len(poms),
            "modules_selected": len(selected), "modules_processed": index,
            "modules_resolved": len(models), "modules_failed": len(failures),
            "failures": failures,
        }
        (output_dir / "prototype-progress.json").write_text(
            json.dumps(progress, indent=2) + "\\n", encoding="utf-8")
        print(f"[MODEL] Progress {index}/{len(selected)}; resolved={len(models)}; failed={len(failures)}", flush=True)

    module_coordinates = {item["project"] for item in models}
    edges = []
    for model in models:
        for dep in model["dependencies"]:
            edges.append({
                "from": model["project"], "to": dep["coordinate"],
                "dependency_key": dep["key"],
                "scope": dep["scope"], "optional": dep["optional"],
                "exclusions": dep["exclusions"],
                "reactor_dependency": dep["coordinate"] in module_coordinates,
            })

    managed_count = sum(item["dependency_management_count"] for item in models)
    bom_count = sum(len(item["imported_boms"]) for item in models)
    graph = {
        "schema_version": "0.2-effective-model",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root_pom": str(root_pom),
        "modules_discovered": len(poms),
        "modules_selected": len(selected),
        "modules_resolved": len(models),
        "modules_failed": len(failures),
        "collection_status": "incomplete" if failures or len(selected) != len(poms) else "complete",
        "resolution_kind": "effective-model-with-direct-dependencies-and-management",
        "summary": {
            "direct_dependency_edges": len(edges),
            "dependency_management_entries": managed_count,
            "imported_bom_entries": bom_count,
        },
        "models": models,
        "edges": edges,
        "failures": failures,
        "limitations": [
            "This stage extracts Maven effective-model declarations; it does not resolve transitive artifacts.",
            "Dependency-management entries and imported BOM declarations are preserved as model evidence, not treated as resolved dependency edges.",
            "A bounded module sample is not a complete reactor graph.",
            "Maven profiles and settings affect the effective model.",
            "Maven POM extensions may load during model building; use an isolated credential-free runner.",
        ],
    }
    canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    graph["sha256"] = hashlib.sha256(canonical).hexdigest()
    (output_dir / "effective-model-graph.json").write_text(
        json.dumps(graph, indent=2) + "\\n", encoding="utf-8")
    return graph


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pom", default="pom.xml")
    parser.add_argument("--output-dir", default="effective-model-prototype")
    parser.add_argument("--maven", default="mvn")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--max-modules", type=int, default=10,
                        help="Maximum reactor POMs to inspect; 0 means all")
    args = parser.parse_args()
    try:
        graph = collect(Path(args.pom), Path(args.output_dir), args.maven,
                        args.timeout, args.max_modules)
        print(f"Resolved {graph['modules_resolved']}/{graph['modules_selected']} selected models")
        print(f"Direct dependency edges: {len(graph['edges'])}")
        print(f"Dependency-management entries: {graph['summary']['dependency_management_entries']}")
        print(f"Imported BOM entries: {graph['summary']['imported_bom_entries']}")
        print(f"Status: {graph['collection_status']}")
        return 2 if graph["modules_failed"] else 0
    except Exception as exc:
        print(f"Prototype failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
