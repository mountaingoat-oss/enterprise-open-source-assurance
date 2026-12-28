"""Maven artifact-POM provenance inspection helpers."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def cached_pom(repository: Path, group: str, artifact: str, version: str) -> Path | None:
    path = repository.joinpath(*group.split("."), artifact, version, artifact + "-" + version + ".pom")
    return path if path.is_file() else None


def inspect_dependency_provenance(repository: Path, owner_group: str, owner_artifact: str,
                                   owner_version: str, target_group: str, target_artifact: str,
                                   max_depth: int = 12, fetch_pom=None) -> dict:
    """Walk the resolved artifact POM, parent POMs and imported BOMs.

    This records declarations supplying the dependency's own metadata. It does
    not claim those declarations control the consuming project's mediation.
    """
    visited: set[tuple[str, str, str]] = set()
    declarations: list[dict] = []
    unresolved: list[dict] = []

    def visit(g: str, a: str, v: str, depth: int, role: str) -> None:
        key = (g, a, v)
        if key in visited:
            return
        if depth > max_depth:
            unresolved.append({"coordinate": ":".join(key), "reason": "maximum_depth"})
            return
        visited.add(key)
        pom = cached_pom(repository, g, a, v)
        if pom is None and fetch_pom is not None:
            fetch_result = fetch_pom(g, a, v)
            if fetch_result.get("returncode") != 0:
                unresolved.append({"coordinate": ":".join(key), "reason": "upstream_pom_fetch_failed",
                                   "detail": fetch_result.get("output", "")[-1500:]})
                return
            pom = cached_pom(repository, g, a, v)
        if pom is None:
            unresolved.append({"coordinate": ":".join(key), "reason": "pom_not_cached"})
            return
        try:
            project = ET.parse(pom).getroot()
        except ET.ParseError as exc:
            unresolved.append({"coordinate": ":".join(key), "reason": "invalid_pom", "detail": str(exc)[:300]})
            return

        parent = next((item for item in project if _local(item.tag) == "parent"), None)
        if parent is not None:
            fields = {_local(item.tag): (item.text or "").strip() for item in parent}
            pg, pa, pv = fields.get("groupId"), fields.get("artifactId"), fields.get("version")
            if pg and pa and pv and not pv.startswith("${"):
                visit(pg, pa, pv, depth + 1, "parent")
            else:
                unresolved.append({"coordinate": ":".join(key), "reason": "unresolved_parent", "parent": fields})

        for section in project.iter():
            section_name = _local(section.tag)
            if section_name not in ("dependencies", "dependencyManagement"):
                continue
            for dependency in list(section):
                if _local(dependency.tag) != "dependency":
                    continue
                fields = {_local(item.tag): (item.text or "").strip() for item in dependency}
                if fields.get("groupId") == target_group and fields.get("artifactId") == target_artifact:
                    expression = fields.get("version") or ""
                    declarations.append({
                        "pom": str(pom), "owner_coordinate": ":".join(key),
                        "owner_role": role, "section": section_name,
                        "version_expression": expression,
                        "property_reference": expression[2:-1] if expression.startswith("${") and expression.endswith("}") else None,
                        "scope": fields.get("scope"), "type": fields.get("type"),
                        "classifier": fields.get("classifier"),
                    })
                if fields.get("type") == "pom" and fields.get("scope") == "import":
                    bg, ba, bv = fields.get("groupId"), fields.get("artifactId"), fields.get("version")
                    if bg and ba and bv and not bv.startswith("${"):
                        visit(bg, ba, bv, depth + 1, "imported_bom")
                    else:
                        unresolved.append({"coordinate": ":".join(key), "reason": "unresolved_imported_bom", "bom": fields})

    visit(owner_group, owner_artifact, owner_version, 0, "dependency_path_artifact")
    return {
        "declarations": declarations,
        "unresolved": unresolved,
        "inspected_pom_count": len(visited),
        "complete": not unresolved,
    }
