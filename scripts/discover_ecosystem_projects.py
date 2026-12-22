#!/usr/bin/env python3
"""Discover supported and candidate ecosystem project roots across a source repository.

This is a filesystem-only discovery pass. It never installs dependencies and never
assumes that a repository has a single root project.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "target", "dist",
    "build", "out", ".venv", "venv", "__pycache__", ".tox", ".next",
    ".nuxt", "coverage", "bower_components",
}
MARKERS = {
    "npm": {"manifests": ["package.json"], "lockfiles": ["package-lock.json", "npm-shrinkwrap.json"]},
    "yarn": {"manifests": ["package.json"], "lockfiles": ["yarn.lock"]},
    "pnpm": {"manifests": ["package.json"], "lockfiles": ["pnpm-lock.yaml"]},
    "maven": {"manifests": ["pom.xml"], "lockfiles": []},
    "python": {"manifests": ["pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "requirements.txt"], "lockfiles": ["poetry.lock", "Pipfile.lock", "uv.lock", "pdm.lock"]},
    "go": {"manifests": ["go.mod"], "lockfiles": ["go.sum"]},
    "rust": {"manifests": ["Cargo.toml"], "lockfiles": ["Cargo.lock"]},
}
LOCK_TO_ECOSYSTEM = {
    "package-lock.json": "npm", "npm-shrinkwrap.json": "npm",
    "yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm",
    "pom.xml": "maven", "pyproject.toml": "python", "setup.py": "python",
    "setup.cfg": "python", "poetry.lock": "python", "Pipfile.lock": "python",
    "uv.lock": "python", "pdm.lock": "python", "go.mod": "go", "go.sum": "go",
    "Cargo.toml": "rust", "Cargo.lock": "rust",
}


def discover(root: Path) -> dict:
    root = root.resolve()
    files: list[str] = []
    for current, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS and not (Path(current) / d).is_symlink())
        for name in names:
            if name in LOCK_TO_ECOSYSTEM or name == "package.json" or (name.startswith("requirements") and name.endswith(".txt")):
                path = (Path(current) / name).relative_to(root).as_posix()
                files.append(path)

    projects = []
    for ecosystem, spec in MARKERS.items():
        lock_names = set(spec["lockfiles"])
        manifest_names = set(spec["manifests"])
        relevant = [p for p in files if Path(p).name in lock_names | manifest_names or (ecosystem == "python" and Path(p).name.startswith("requirements") and Path(p).name.endswith(".txt"))]
        lock_roots = {str(Path(p).parent.as_posix()) if Path(p).parent.as_posix() != "." else "."
                      for p in relevant if Path(p).name in lock_names}
        manifest_roots = {str(Path(p).parent.as_posix()) if Path(p).parent.as_posix() != "." else "."
                          for p in relevant if Path(p).name in manifest_names or (ecosystem == "python" and Path(p).name.startswith("requirements") and Path(p).name.endswith(".txt"))}
        # A lockfile defines the project root. Descendant manifests belong to that
        # project (often workspaces) and must not be emitted as independent projects.
        roots = set(lock_roots)
        for candidate in manifest_roots:
            if not any(lock_root == "." or candidate == lock_root or candidate.startswith(lock_root + "/")
                       for lock_root in lock_roots):
                roots.add(candidate)
        for project_root in sorted(roots):
            prefix = "" if project_root == "." else project_root + "/"
            manifests = sorted(p for p in relevant if p.startswith(prefix) and (Path(p).name in manifest_names or (ecosystem == "python" and Path(p).name.startswith("requirements") and Path(p).name.endswith(".txt"))))
            locks = sorted(p for p in relevant if p.startswith(prefix) and "/" not in p[len(prefix):] and Path(p).name in lock_names)
            if not manifests and not locks:
                continue
            if locks:
                status = "lockfile_found"
            elif ecosystem == "maven" and "pom.xml" in manifests:
                status = "manifest_found"
            else:
                status = "manifest_without_lockfile"
            projects.append({
                "project_id": f"{ecosystem}:{project_root}",
                "ecosystem": ecosystem,
                "project_root": project_root,
                "manifest_paths": manifests,
                "lockfile_paths": locks,
                "discovery_status": status,
                "collector_status": "available" if ecosystem in {"maven", "npm"} and locks else "unsupported",
            })

    projects.sort(key=lambda item: (item["ecosystem"], item["project_root"]))
    counts = {}
    for project in projects:
        counts[project["ecosystem"]] = counts.get(project["ecosystem"], 0) + 1
    return {
        "schema_version": "1.0",
        "discovery_scope": "entire_repository",
        "excluded_directory_names": sorted(EXCLUDED_DIRS),
        "projects_discovered": len(projects),
        "ecosystem_project_counts": counts,
        "projects": projects,
        "coverage": {
            "ecosystems_scanned": sorted(MARKERS),
            "collector_available": ["maven", "npm"],
            "collector_not_yet_available": ["python", "go", "rust", "yarn", "pnpm"],
            "note": "Discovery does not imply dependency resolution. A manifest without a lockfile is recorded but is not treated as a complete dependency graph.",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    result = discover(Path(args.root))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"projects_discovered": result["projects_discovered"],
                      "ecosystem_project_counts": result["ecosystem_project_counts"],
                      "output": str(output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
