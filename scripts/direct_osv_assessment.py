#!/usr/bin/env python3
"""Run direct OSV queries for the full canonical inventory and assess advisory versions."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

# When invoked as `python scripts/direct_osv_assessment.py`, Python puts the
# scripts directory (not the repository root) on sys.path. Add the repository
# root so the package-qualified imports below work in both script and module
# invocation modes.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.osv_direct_query import query_inventory
from scripts.osv_severity import severity_from_advisory
from scripts.vulnerability_applicability import ENGINE_VERSION, evaluate_applicability


def _finding_id(assessment_id: str, package_id: str, advisory_id: str) -> str:
    raw = json.dumps([assessment_id, package_id, advisory_id], separators=(",", ":"))
    return "vuln-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def assess_inventory(inventory: dict, query_result: dict) -> dict:
    packages = inventory.get("canonical_packages")
    package_results = query_result.get("package_results")
    if not isinstance(packages, list) or not isinstance(package_results, list):
        raise ValueError("Inventory packages and direct OSV package_results must be arrays.")

    packages_by_id = {p.get("package_id"): p for p in packages if p.get("package_id")}
    outcomes_by_id = {}
    for outcome in package_results:
        package_id = outcome.get("package_id")
        if not package_id or package_id in outcomes_by_id:
            raise ValueError("Direct OSV results contain a missing or duplicate package_id.")
        outcomes_by_id[package_id] = outcome

    expected_ids = set(packages_by_id)
    actual_ids = set(outcomes_by_id)
    if expected_ids != actual_ids or len(package_results) != len(packages):
        missing = sorted(expected_ids - actual_ids)
        extra = sorted(actual_ids - expected_ids)
        raise ValueError(f"Direct OSV coverage mismatch; missing={missing}, extra={extra}")

    findings = []
    package_outcomes = []
    for package in packages:
        package_id = package["package_id"]
        outcome = outcomes_by_id[package_id]
        package_outcomes.append({
            "package_id": package_id,
            "purl": package.get("purl"),
            "dependency_presence": package.get("dependency_presence", "unknown"),
            "exposure_status": package.get("exposure_status", "active"),
            "active_dependency": package.get("active_dependency"),
            "installed_version": package.get("version"),
            "query_status": outcome.get("query_status"),
            "query_reason": outcome.get("reason"),
            "advisory_ids": outcome.get("advisory_ids", []),
            "advisory_fetch_failures": outcome.get("advisory_fetch_failures", []),
            "advisory_retrieval_status": outcome.get("advisory_retrieval_status", "unknown"),
        })
        status = outcome.get("query_status")
        if status not in {"queried", "query_failed", "identity_unresolved", "not_supported", "omitted_dependency"}:
            raise ValueError(f"Unknown query status for package {package_id}: {status!r}")
        advisories = outcome.get("advisories")
        if not isinstance(advisories, list):
            raise ValueError(f"Advisories for package {package_id} are not an array.")
        seen = set()
        for advisory in advisories:
            if not isinstance(advisory, dict) or not advisory.get("id"):
                raise ValueError(f"Malformed advisory document for package {package_id}.")
            advisory_id = str(advisory["id"])
            if advisory_id in seen:
                continue
            seen.add(advisory_id)
            evaluated = evaluate_applicability(package, advisory)
            affected_records = advisory.get("affected")
            if not isinstance(affected_records, list):
                affected_records = []
            severity = severity_from_advisory(advisory)
            references = advisory.get("references")
            if not isinstance(references, list):
                references = []
            findings.append({
                "vulnerability_id": _finding_id(
                    str(inventory.get("assessment_id") or ""),
                    package_id,
                    advisory_id,
                ),
                "assessment_id": inventory.get("assessment_id"),
                "source_commit": inventory.get("source_commit"),
                "package_id": package_id,
                "purl": package.get("purl"),
                "ecosystem": package.get("ecosystem"),
                "package_name": (
                    f"{package.get('namespace')}:{package.get('name')}"
                    if package.get("namespace") else package.get("name")
                ),
                "package_version": package.get("version"),
                "advisory_id": advisory_id,
                "primary_advisory_id": advisory_id,
                "advisory_ids": [advisory_id],
                "severity": severity["severity"],
                "severity_source": severity["severity_source"],
                "cvss_vector": severity["cvss_vector"],
                "cvss_score": severity["cvss_score"],
                "summary": advisory.get("summary") or advisory.get("details"),
                "affected_versions": sorted({
                    str(v) for affected in affected_records
                    if isinstance(affected, dict)
                    for v in (affected.get("versions") or []) if v
                }),
                "affected_ranges": [
                    {"affected_package": item.get("package") or {},
                     "type": version_range.get("type"),
                     "events": version_range.get("events", []),
                     "database_specific": version_range.get("database_specific", {})}
                    for item in affected_records if isinstance(item, dict)
                    for version_range in (item.get("ranges") or [])
                    if isinstance(version_range, dict)
                ],
                "references": sorted({
                    str(ref.get("url")) for ref in references
                    if isinstance(ref, dict) and ref.get("url")
                }),
                "query_status": outcome.get("query_status"),
                "advisory_retrieval_status": outcome.get("advisory_retrieval_status", "unknown"),
                "version_status": evaluated["version_status"],
                "version_status_reason": evaluated["assessment_reason"],
                "version_assessment_evidence": evaluated["assessment_evidence"],
                "applicability_status": "not_assessed",
                "exposure_status": package.get("exposure_status", "inventory_only"),
                "active_dependency": package.get("active_dependency"),
            })

    findings.sort(key=lambda item: (
        item.get("package_name") or "",
        item.get("package_version") or "",
        item["advisory_id"],
    ))
    query_counts = {}
    for item in package_outcomes:
        status = item.get("query_status") or "missing_status"
        query_counts[status] = query_counts.get(status, 0) + 1
    version_counts = {}
    for finding in findings:
        status = finding["version_status"]
        version_counts[status] = version_counts.get(status, 0) + 1

    return {
        "schema_version": "1.1",
        "assessment_id": inventory.get("assessment_id"),
        "source_commit": inventory.get("source_commit"),
        "engine": "eosa-direct-osv-version-assessment",
        "engine_version": "1.0.0",
        "summary": {
            "canonical_packages": len(packages),
            "packages_with_query_outcomes": len(package_outcomes),
            "query_status_counts": query_counts,
            "packages_with_partial_advisory_retrieval": sum(item["advisory_retrieval_status"] == "partial" for item in package_outcomes),
            "packages_with_failed_advisory_retrieval": sum(item["advisory_retrieval_status"] == "failed" for item in package_outcomes),
            "advisory_fetch_failures": sum(len(item["advisory_fetch_failures"]) for item in package_outcomes),
            "matched_package_advisory_pairs": len(findings),
            "unique_advisories": len({f["advisory_id"] for f in findings}),
            "packages_with_matches": len({f["package_id"] for f in findings}),
            "version_assessment_counts": version_counts,
            "version_assessments": len(findings),
            "applicability_assessed": 0,
            "version_evaluator_version": ENGINE_VERSION,
        },
        "package_query_outcomes": package_outcomes,
        "findings": findings,
        "unmatched_observations": [],
        "semantics": {
            "match_basis": "direct OSV query by exact canonical PURL and installed version",
            "version_status": "evidence-backed advisory version-range/list evaluation",
            "applicability_status": "not_assessed",
            "reachability": "not_assessed",
            "limitations": [
                "Maven version ordering supports common qualifiers, not the complete Maven ComparableVersion specification.",
                "Unsupported ecosystems and uncertain range syntax remain range_undetermined.",
                "Version applicability does not establish source-code reachability or exploitability.",
                "Packages without usable PURL/version identity remain explicit identity_unresolved outcomes.",
                "Maven omitted-only dependency versions remain in inventory but are excluded from active OSV vulnerability findings.",
                "Query failures and advisory-document retrieval failures remain explicit package outcomes.",
            ],
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--query-output", required=True)
    parser.add_argument("--assessment-output", required=True)
    args = parser.parse_args()
    try:
        inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
        query_result = query_inventory(inventory)
        assessment = assess_inventory(inventory, query_result)
        query_path = Path(args.query_output)
        assessment_path = Path(args.assessment_output)
        query_path.parent.mkdir(parents=True, exist_ok=True)
        assessment_path.parent.mkdir(parents=True, exist_ok=True)
        query_path.write_text(json.dumps(query_result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assessment_path.write_text(json.dumps(assessment, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(assessment["summary"], indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"Direct OSV assessment failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
