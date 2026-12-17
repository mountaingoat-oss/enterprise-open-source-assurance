#!/usr/bin/env python3
"""Prototype a build-free Maven effective-model and direct-dependency extractor.

This is deliberately a model-resolution prototype, not yet a complete
transitive dependency resolver. It invokes only Maven Help Plugin's
help:effective-pom goal for selected reactor POMs; it does not invoke
compile, test, package, install, or deploy lifecycle phases.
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
except ImportError:  # Direct script execution from the scripts directory
    from maven_dependency_graph import discover_poms

HELP_PLUGIN = "org.apache.maven.plugins:maven-help-plugin:3.5.1:effective-pom"
NS = {"m": "http://maven.apache.org/POM/4.0.0"}
UNRESOLVED = re.compile(r"\$\{[^}]+\}")


def value(parent: ET.Element, name: str) -> str | None:
    node = parent.find(f"m:{name}", NS)
    if node is None or node.text is None:
        return None
    result = node.text.strip()
    return result or None


def coordinate(group: str | None, artifact: str | None,
               version: str | None, packaging: str | None = None,
               classifier: str | None = None) -> str:
    if not group or not artifact or not version:
        raise ValueError(f"Incomplete effective Maven coordinate: {group}:{artifact}:{version}")
    parts = [group, artifact]
    if packaging:
        parts.append(packaging)
    if classifier:
        parts.append(classifier)
    parts.append(version)
    return ":".join(parts)


def parse_dependency(dep: ET.Element, project: str, *, managed: bool = False) -> dict:
    fields = {
        "group_id": value(dep, "groupId"),
        "artifact_id": value(dep, "artifactId"),
        "version": value(dep, "version"),
        "type": value(dep, "type") or "jar",
        "classifier": value(dep, "classifier"),
        "scope": value(dep, "scope") or ("import" if value(dep, "type") == "pom" else "compile"),
        "optional": (value(dep, "optional") or "false").lower() == "true",
    }
    unresolved = [v for v in fields.values()
                  if isinstance(v, str) and UNRESOLVED.search(v)]
    if unresolved:
        kind = "dependency-management entry" if managed else "dependency"
        raise ValueError(f"Unresolved property in {kind} for {project}: {fields}")
    if not fields["group_id"] or not fields["artifact_id"]:
        raise ValueError(f"Incomplete dependency coordinates in {project}: {fields}")

    exclusions = []
    for exclusion in dep.findall("m:exclusions/m:exclusion", NS):
        item = {
            "group_id": value(exclusion, "groupId"),
            "artifact_id": value(exclusion, "artifactId"),
        }
        if not item["group_id"] or not item["artifact_id"]:
            raise ValueError(f"Incomplete exclusion in {project}: {item}")
        exclusions.append(item)

    result = {**fields, "exclusions": exclusions}
    if fields["version"]:
        result["coordinate"] = coordinate(
            fields["group_id"], fields["artifact_id"], fields["version"],
            fields["type"], fields["classifier"])
    else:
        # Keep versionless management declarations visible instead of silently
        # dropping them. Maven may supply the version through imported BOMs.
        result["coordinate"] = None
    if managed:
        result["imported_bom"] = fields["type"] == "pom" and fields["scope"] == "import"
    return result


def parse_effective_pom(path: Path) -> dict:
    root = ET.parse(path).getroot()
    group = value(root, "groupId")
    artifact = value(root, "artifactId")
    version = value(root, "version")
    packaging = value(root, "packaging") or "jar"
    project = coordinate(group, artifact, version, packaging)

    dependencies = [
        parse_dependency(dep, project)
        for dep in root.findall("m:dependencies/m:dependency", NS)
    ]
    managed_dependencies = [
        parse_dependency(dep, project, managed=True)
        for dep in root.findall(
            "m:dependencyManagement/m:dependencies/m:dependency", NS)
    ]

    return {
        "project": project,
        "group_id": group,
        "artifact_id": artifact,
        "version": version,
        "packaging": packaging,
        "dependencies": dependencies,
        "dependency_management": managed_dependencies,
    }

def resolve_effective_model(pom: Path, output_dir: Path, mvn: str,
                            timeout: int) -> dict:
    output = output_dir / (hashlib.sha256(str(pom).encode()).hexdigest()[:16] + ".effective-pom.xml")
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
            json.dumps(progress, indent=2) + "\n", encoding="utf-8")
        print(f"[MODEL] Progress {index}/{len(selected)}; resolved={len(models)}; failed={len(failures)}", flush=True)

    module_coordinates = {item["project"] for item in models}
    edges = []
    management_entries = []
    for model in models:
        for dep in model["dependencies"]:
            edges.append({
                "from": model["project"], "to": dep["coordinate"],
                "scope": dep["scope"], "optional": dep["optional"],
                "exclusions": dep["exclusions"],
                "reactor_dependency": dep["coordinate"] in module_coordinates,
            })
        for dep in model["dependency_management"]:
            management_entries.append({"from": model["project"], **dep})
    graph = {
        "schema_version": "0.2-prototype",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root_pom": str(root_pom),
        "modules_discovered": len(poms),
        "modules_selected": len(selected),
        "modules_resolved": len(models),
        "modules_failed": len(failures),
        "collection_status": "incomplete" if failures or len(selected) != len(poms) else "complete",
        "resolution_kind": "effective-model-direct-dependencies-only",
        "models": models,
        "edges": edges,
        "dependency_management_entries": management_entries,
        "dependency_management_entry_count": len(management_entries),
        "failures": failures,
        "limitations": [
            "Prototype captures effective POM direct dependencies and dependency-management declarations; it does not yet resolve transitive artifacts.",
            "A bounded module sample is not a complete reactor graph.",
            "Dependency-management entries describe Maven version constraints and imported BOMs; they are not resolved dependency edges.",
            "Exclusions are preserved as model metadata but are not yet applied to a transitive dependency traversal.",
            "Profiles and Maven settings affect the effective model.",
            "Maven POM extensions may load during model building; use an isolated credential-free runner.",
        ],
    }
    canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
    graph["sha256"] = hashlib.sha256(canonical).hexdigest()
    (output_dir / "effective-model-graph.json").write_text(
        json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    if failures:
        return graph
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
        print(f"Status: {graph['collection_status']}")
        return 2 if graph["modules_failed"] else 0
    except Exception as exc:
        print(f"Prototype failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
