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
    inspected_poms: list[dict] = []
    imported_boms: list[dict] = []

    def visit(g: str, a: str, v: str, depth: int, role: str,
              inherited_properties: dict[str, str] | None = None) -> None:
        inherited_properties = dict(inherited_properties or {})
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

        inspected_poms.append({"coordinate": ":".join(key), "role": role, "pom_name": pom.name})

        # Maven model properties: built-ins such as project.version/pom.version
        # resolve from the coordinate being inspected; user properties override/add.
        properties = dict(inherited_properties)
        properties.update({
            "project.groupId": g, "pom.groupId": g,
            "project.artifactId": a, "pom.artifactId": a,
            "project.version": v, "pom.version": v,
            "version": v,
        })
        props_element = next((item for item in project if _local(item.tag) == "properties"), None)
        if props_element is not None:
            properties.update({_local(item.tag): (item.text or "").strip() for item in props_element})
        def interpolate(expression: str) -> str:
            value = expression or ""
            for _ in range(12):
                match = __import__("re").search(r"\$\{([^}]+)\}", value)
                if not match:
                    return value
                replacement = properties.get(match.group(1))
                if replacement is None:
                    return value
                value = value[:match.start()] + replacement + value[match.end():]
            return value

        parent = next((item for item in project if _local(item.tag) == "parent"), None)
        if parent is not None:
            fields = {_local(item.tag): (item.text or "").strip() for item in parent}
            pg, pa, pv = fields.get("groupId"), fields.get("artifactId"), fields.get("version")
            pv = interpolate(pv or "")
            if pg and pa and pv and "${" not in pv:
                visit(pg, pa, pv, depth + 1, "parent", properties)
                # Parent declarations/properties are inherited by child Maven models.
            else:
                unresolved.append({"coordinate": ":".join(key), "reason": "unresolved_parent", "parent": fields,
                                   "resolved_version": pv})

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
                        "resolved_version_expression": interpolate(expression),
                        "property_reference": expression[2:-1] if expression.startswith("${") and expression.endswith("}") else None,
                        "scope": fields.get("scope"), "type": fields.get("type"),
                        "classifier": fields.get("classifier"),
                    })
                if fields.get("type") == "pom" and fields.get("scope") == "import":
                    bg, ba, raw_bv = fields.get("groupId"), fields.get("artifactId"), fields.get("version")
                    bv = interpolate(raw_bv or "")
                    if bg and ba and bv and "${" not in bv:
                        imported_boms.append({
                            "imported_by": ":".join(key),
                            "group_id": bg, "artifact_id": ba,
                            "declared_version": raw_bv,
                            "resolved_version": bv,
                        })
                        visit(bg, ba, bv, depth + 1, "imported_bom", properties)
                    else:
                        unresolved.append({"coordinate": ":".join(key), "reason": "unresolved_imported_bom",
                                           "bom": fields, "resolved_version": bv})

    visit(owner_group, owner_artifact, owner_version, 0, "dependency_path_artifact")
    return {
        "declarations": declarations,
        "unresolved": unresolved,
        "inspected_pom_count": len(visited),
        "inspected_poms": inspected_poms,
        "imported_boms": imported_boms,
        "complete": not unresolved,
    }
