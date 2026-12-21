#!/usr/bin/env python3
"""Build the bounded dashboard assessment envelope; retain raw evidence as artifacts."""
import argparse, gzip, hashlib, json
from pathlib import Path


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser()
    for key in ("inventory", "assessment", "output", "product"):
        parser.add_argument("--" + key, required=True)
    args = parser.parse_args()
    inventory = load(args.inventory)
    assessment = load(args.assessment)

    if inventory.get("assessment_id") != assessment.get("assessment_id"):
        raise ValueError("Assessment and inventory IDs do not match")
    if inventory.get("source_commit") != assessment.get("source_commit"):
        raise ValueError("Assessment and inventory source commits do not match")

    packages = inventory.get("canonical_packages", [])
    outcomes = assessment.get("package_query_outcomes", [])
    package_ids = [item.get("package_id") for item in packages]
    outcome_ids = [item.get("package_id") for item in outcomes]
    if (len(package_ids) != len(outcome_ids)
            or len(set(outcome_ids)) != len(outcome_ids)
            or set(package_ids) != set(outcome_ids)):
        raise ValueError("Assessment query outcomes must cover every canonical package exactly once")

    findings = assessment.get("findings", [])
    payload = {
        "assessment_id": inventory["assessment_id"],
        "source_commit": inventory["source_commit"],
        "product": args.product,
        "findings_document": {
            "normalisation_method": "canonical-inventory-direct-osv-version-assessment",
            "summary": assessment.get("summary", {}),
            "findings": findings,
        },
        "canonical_inventory_document": inventory,
        "vulnerability_assessment_document": assessment,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as destination:
        with gzip.GzipFile(filename="", mode="wb", fileobj=destination, mtime=0) as compressed:
            compressed.write(raw)

    compressed_size = output.stat().st_size
    if compressed_size > 25 * 1024 * 1024 or len(raw) > 64 * 1024 * 1024:
        output.unlink(missing_ok=True)
        raise ValueError(
            "Assessment/inventory alone exceeds dashboard limits: "
            f"compressed={compressed_size} bytes, uncompressed={len(raw)} bytes. "
            "Do not remove package or finding records; use the dashboard's bounded "
            "inventory ingestion path."
        )
    print(json.dumps({
        "assessment_id": inventory["assessment_id"],
        "canonical_packages": len(packages),
        "query_outcomes": len(outcomes),
        "findings": len(findings),
        "uncompressed_bytes": len(raw),
        "compressed_bytes": compressed_size,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }, indent=2))


if __name__ == "__main__":
    main()
