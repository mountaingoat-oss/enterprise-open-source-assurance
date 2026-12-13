#!/usr/bin/env python3
"""Reconcile Syft CycloneDX package identifiers with OSV source/SBOM extraction."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path


def _walk_components(value):
    if isinstance(value, dict):
        if isinstance(value.get("purl"), str) and value["purl"].startswith("pkg:"):
            yield value
        for key in ("components", "component"):
            child = value.get(key)
            if isinstance(child, (dict, list)):
                yield from _walk_components(child)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_components(item)


def _relative_source(path: str) -> str:
    marker = "/target/"
    if marker in path:
        return "target/" + path.split(marker, 1)[1]
    marker = "/evidence-output/"
    if marker in path:
        return "evidence-output/" + path.split(marker, 1)[1]
    return path


def _ecosystem(purl: str) -> str:
    try:
        return purl[4:].split("/", 1)[0].lower()
    except (IndexError, AttributeError):
        return "unknown"


def sbom_inventory(sbom: dict) -> dict[str, dict]:
    inventory = {}
    for component in _walk_components(sbom):
        purl = component["purl"]
        item = inventory.setdefault(purl, {
            "purl": purl,
            "ecosystem": _ecosystem(purl),
            "name": component.get("name"),
            "version": component.get("version"),
            "bom_refs": []
        })
        bom_ref = component.get("bom-ref")
        if bom_ref and bom_ref not in item["bom_refs"]:
            item["bom_refs"].append(bom_ref)
    return inventory


def osv_inventory(data: dict) -> dict[str, dict]:
    inventory = {}
    for result in data.get("results", []) if isinstance(data, dict) else []:
        source = result.get("source", {}) or {}
        source_path = _relative_source(str(source.get("path", "")))
        source_type = source.get("type", "unknown")
        for entry in result.get("packages", []):
            package = entry.get("package", {}) or {}
            purl = package.get("purl")
            if not isinstance(purl, str) or not purl.startswith("pkg:"):
                continue
            item = inventory.setdefault(purl, {
                "purl": purl,
                "ecosystem": _ecosystem(purl),
                "name": package.get("name"),
                "version": package.get("version"),
                "record_count": 0,
                "source_files": [],
                "source_types": [],
                "vulnerability_group_count": 0
            })
            item["record_count"] += 1
            if source_path and source_path not in item["source_files"]:
                item["source_files"].append(source_path)
            if source_type not in item["source_types"]:
                item["source_types"].append(source_type)
            item["vulnerability_group_count"] += len(entry.get("groups", []))
    for item in inventory.values():
        item["source_files"].sort()
        item["source_types"].sort()
    return inventory


def reconcile(sbom: dict, source_osv: dict, sbom_osv: dict) -> dict:
    syft = sbom_inventory(sbom)
    source = osv_inventory(source_osv)
    osv_bom = osv_inventory(sbom_osv)
    syft_ids, source_ids, osv_bom_ids = set(syft), set(source), set(osv_bom)

    def details(ids, inventory):
        return [inventory[purl] for purl in sorted(ids)]

    ecosystems = sorted(
        {item["ecosystem"] for inv in (syft, source, osv_bom) for item in inv.values()}
    )
    by_ecosystem = {}
    for ecosystem in ecosystems:
        s = {p for p, v in syft.items() if v["ecosystem"] == ecosystem}
        o = {p for p, v in source.items() if v["ecosystem"] == ecosystem}
        b = {p for p, v in osv_bom.items() if v["ecosystem"] == ecosystem}
        by_ecosystem[ecosystem] = {
            "syft_unique_purls": len(s),
            "osv_source_unique_purls": len(o),
            "osv_sbom_unique_purls": len(b),
            "syft_and_osv_source": len(s & o),
            "syft_only": len(s - o),
            "osv_source_only": len(o - s),
            "syft_and_osv_sbom": len(s & b),
            "syft_missing_from_osv_sbom": len(s - b),
            "osv_sbom_not_in_syft": len(b - s)
        }

    return {
        "schema_version": "1.0",
        "comparison_method": "Exact PURL string equality; no semantic/version aliasing is attempted.",
        "summary": {
            "syft_unique_purls": len(syft_ids),
            "osv_source_records": sum(v["record_count"] for v in source.values()),
            "osv_source_unique_purls": len(source_ids),
            "osv_source_duplicate_records": sum(v["record_count"] - 1 for v in source.values()),
            "osv_sbom_unique_purls": len(osv_bom_ids),
            "syft_and_osv_source": len(syft_ids & source_ids),
            "syft_only_vs_osv_source": len(syft_ids - source_ids),
            "osv_source_only_vs_syft": len(source_ids - syft_ids),
            "syft_and_osv_sbom": len(syft_ids & osv_bom_ids),
            "syft_missing_from_osv_sbom": len(syft_ids - osv_bom_ids),
            "osv_sbom_not_in_syft": len(osv_bom_ids - syft_ids)
        },
        "by_ecosystem": by_ecosystem,
        "syft_only_vs_osv_source": details(syft_ids - source_ids, syft),
        "osv_source_only_vs_syft": details(source_ids - syft_ids, source),
        "syft_missing_from_osv_sbom": details(syft_ids - osv_bom_ids, syft),
        "osv_sbom_not_in_syft": details(osv_bom_ids - syft_ids, osv_bom)
    }


def render_markdown(result: dict) -> str:
    summary = result["summary"]
    lines = [
        "# Package Inventory Reconciliation",
        "",
        f'Comparison method: {result["comparison_method"]}',
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "|---|---:|"
    ]
    labels = [
        ("Syft unique PURLs", "syft_unique_purls"),
        ("OSV source records (including repeats)", "osv_source_records"),
        ("OSV source unique PURLs", "osv_source_unique_purls"),
        ("Repeated OSV source records", "osv_source_duplicate_records"),
        ("OSV SBOM unique PURLs", "osv_sbom_unique_purls"),
        ("Syft ∩ OSV source", "syft_and_osv_source"),
        ("Syft only vs OSV source", "syft_only_vs_osv_source"),
        ("OSV source only vs Syft", "osv_source_only_vs_syft"),
        ("Syft ∩ OSV SBOM", "syft_and_osv_sbom"),
        ("Syft missing from OSV SBOM", "syft_missing_from_osv_sbom"),
        ("OSV SBOM not in Syft", "osv_sbom_not_in_syft")
    ]
    lines.extend(f"| {label} | {summary[key]} |" for label, key in labels)
    lines += [
        "",
        "## Ecosystem breakdown",
        "",
        "| Ecosystem | Syft | OSV source | OSV SBOM | Syft ∩ source | Syft-only | Source-only |",
        "|---|---:|---:|---:|---:|---:|---:|"
    ]
    for ecosystem, counts in result["by_ecosystem"].items():
        lines.append(
            f'| {ecosystem} | {counts["syft_unique_purls"]} | '
            f'{counts["osv_source_unique_purls"]} | {counts["osv_sbom_unique_purls"]} | '
            f'{counts["syft_and_osv_source"]} | {counts["syft_only"]} | {counts["osv_source_only"]} |'
        )
    lines += [
        "",
        "## Interpretation limits",
        "",
        "- Counts are unique PURL strings unless explicitly labelled as records.",
        "- OSV source records can repeat the same PURL across multiple manifests; repeats are retained in the JSON with source-file attribution.",
        "- Exact PURL differences are investigation leads, not proof of a scanner defect or dependency-coverage failure.",
        "- PURL aliases, missing versions, scopes, optional/test dependencies, Maven resolution context, and package-manager semantics can explain differences.",
        "- The SBOM comparison checks whether OSV accepted the generated SBOM inventory; it does not prove that Syft discovered every dependency in the source repository.",
        "",
        "## Reconciliation details",
        "",
        "The companion JSON contains complete PURL lists and source-file attribution for each difference set.",
        ""
    ]
    return "\n".join(lines)


def write_reconciliation(evidence_dir: Path) -> tuple[dict, str]:
    sbom = json.loads((evidence_dir / "sbom.cdx.json").read_text(encoding="utf-8"))
    source = json.loads((evidence_dir / "osv.json").read_text(encoding="utf-8"))
    osv_bom = json.loads((evidence_dir / "osv-sbom.json").read_text(encoding="utf-8"))
    result = reconcile(sbom, source, osv_bom)
    markdown = render_markdown(result)
    (evidence_dir / "package-reconciliation.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (evidence_dir / "package-reconciliation.md").write_text(markdown, encoding="utf-8")
    return result, markdown
