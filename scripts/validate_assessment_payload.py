#!/usr/bin/env python3
"""Validate the EOSA GitHub-ingestion payload against dashboard limits and evidence contract."""
from __future__ import annotations

import argparse
import gzip
import json
from pathlib import Path


MAX_COMPRESSED = 25 * 1024 * 1024
MAX_DECOMPRESSED = 64 * 1024 * 1024


def validate(path: Path) -> dict:
    compressed_size = path.stat().st_size
    if compressed_size > MAX_COMPRESSED:
        raise ValueError(f"Compressed payload is {compressed_size} bytes; API limit is {MAX_COMPRESSED}.")
    with gzip.open(path, "rb") as stream:
        raw = stream.read(MAX_DECOMPRESSED + 1)
    if len(raw) > MAX_DECOMPRESSED:
        raise ValueError(f"Decompressed payload exceeds {MAX_DECOMPRESSED} bytes.")
    envelope = json.loads(raw)
    if not isinstance(envelope, dict):
        raise ValueError("Payload root must be an object.")
    evidence = envelope.get("evidence_document")
    if not isinstance(evidence, dict):
        raise ValueError("evidence_document is required.")
    for key in ("sbom", "reconciliation", "normalisation",
                "osv_advisory_evidence", "maven_module_aware_graph"):
        if not isinstance(evidence.get(key), dict):
            raise ValueError(f"evidence_document.{key} must be an object.")
    query = evidence["osv_advisory_evidence"]
    results = query.get("package_results")
    inventory = envelope.get("canonical_inventory_document") or {}
    packages = inventory.get("canonical_packages")
    if not isinstance(results, list) or not isinstance(packages, list):
        raise ValueError("Raw OSV package results and canonical package inventory are required.")
    expected_ids = [item.get("package_id") for item in packages]
    actual_ids = [item.get("package_id") for item in results]
    if len(results) != len(packages) or len(set(actual_ids)) != len(actual_ids) or set(expected_ids) != set(actual_ids):
        raise ValueError("Raw OSV query results do not cover every canonical package exactly once.")
    module_graph = evidence["maven_module_aware_graph"]
    if module_graph.get("collection_status") != "complete":
        raise ValueError("Module-aware Maven graph is not complete.")
    vulnerabilities = envelope.get("vulnerability_assessment_document") or {}
    if vulnerabilities.get("assessment_id") != envelope.get("assessment_id"):
        raise ValueError("Vulnerability assessment ID does not match payload.")
    if vulnerabilities.get("source_commit") != envelope.get("source_commit"):
        raise ValueError("Vulnerability assessment source commit does not match payload.")
    return {
        "compressed_bytes": compressed_size,
        "decompressed_bytes": len(raw),
        "canonical_packages": len(packages),
        "osv_package_outcomes": len(results),
        "raw_advisories": sum(len(item.get("advisories", [])) for item in results),
        "module_graph_modules": module_graph.get("modules_collected"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload-gzip", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(validate(Path(args.payload_gzip)), indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"Assessment payload validation failed: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
