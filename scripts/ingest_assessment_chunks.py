#!/usr/bin/env python3
"""Upload canonical inventory and OSV assessment as bounded API chunks."""
import argparse
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

ASSESSMENT_SUFFIX = "/api/assessments/ingest/github"
CHUNK_PATH = "/api/assessments/ingest/github/chunk"
FINALIZE_PATH = "/api/assessments/ingest/github/finalize"
MAX_CHUNK_BYTES = 5 * 1024 * 1024
PACKAGES_PER_CHUNK = 100


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def post_json(url, token, payload):
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_CHUNK_BYTES:
        raise ValueError(f"Chunk is {len(body)} bytes; limit is {MAX_CHUNK_BYTES}")
    request = urllib.request.Request(
        url, data=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Dashboard returned HTTP {exc.code}: {detail}") from exc


def strip_records(document, array_keys):
    return {key: value for key, value in document.items() if key not in array_keys}


def build_chunks(inventory, assessment):
    packages = inventory.get("canonical_packages", [])
    outcomes = assessment.get("package_query_outcomes", [])
    package_ids = [item.get("package_id") for item in packages]
    outcome_ids = [item.get("package_id") for item in outcomes]
    if (len(package_ids) != len(outcome_ids) or len(set(package_ids)) != len(package_ids)
            or len(set(outcome_ids)) != len(outcome_ids) or set(package_ids) != set(outcome_ids)):
        raise ValueError("Every canonical package must have exactly one OSV query outcome")

    by_package = {}
    for key, source in (
        ("package_observations", inventory.get("package_observations", [])),
        ("package_module_associations", inventory.get("package_module_associations", [])),
        ("findings", assessment.get("findings", [])),
        ("package_query_outcomes", outcomes),
    ):
        grouped = {}
        for item in source:
            grouped.setdefault(item.get("package_id"), []).append(item)
        by_package[key] = grouped

    unmatched = assessment.get("unmatched_observations", [])
    inventory_arrays = {"canonical_packages", "package_observations", "package_module_associations"}
    assessment_arrays = {"findings", "package_query_outcomes", "unmatched_observations"}
    metadata = {
        "inventory_metadata": strip_records(inventory, inventory_arrays),
        "assessment_metadata": strip_records(assessment, assessment_arrays),
    }
    chunks = []
    for start in range(0, len(packages), PACKAGES_PER_CHUNK):
        package_slice = packages[start:start + PACKAGES_PER_CHUNK]
        ids = {item["package_id"] for item in package_slice}
        records = {"canonical_packages": package_slice}
        for key, grouped in by_package.items():
            records[key] = [item for pid in ids for item in grouped.get(pid, [])]
        records["unmatched_observations"] = []
        chunks.append(records)

    if not chunks:
        chunks.append({key: [] for key in (
            "canonical_packages", "package_observations", "package_module_associations",
            "findings", "package_query_outcomes", "unmatched_observations")})

    for offset in range(0, len(unmatched), 500):
        slice_ = unmatched[offset:offset + 500]
        if offset == 0:
            chunks[0]["unmatched_observations"] = slice_
        else:
            chunks.append({key: [] for key in (
                "canonical_packages", "package_observations", "package_module_associations",
                "findings", "package_query_outcomes")} | {"unmatched_observations": slice_})
    return metadata, chunks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--assessment", required=True)
    parser.add_argument("--product", required=True)
    parser.add_argument("--ingest-url", default=os.environ.get("EOSA_INGEST_URL"))
    parser.add_argument("--token", default=os.environ.get("EOSA_INGEST_TOKEN"))
    args = parser.parse_args()
    if not args.ingest_url or not args.token:
        raise ValueError("EOSA_INGEST_URL and EOSA_INGEST_TOKEN are required")
    if not args.ingest_url.endswith(ASSESSMENT_SUFFIX):
        raise ValueError(f"EOSA_INGEST_URL must end with {ASSESSMENT_SUFFIX}")

    inventory, assessment = load(args.inventory), load(args.assessment)
    if inventory.get("assessment_id") != assessment.get("assessment_id"):
        raise ValueError("Assessment and inventory IDs do not match")
    if inventory.get("source_commit") != assessment.get("source_commit"):
        raise ValueError("Assessment and inventory source commits do not match")
    metadata, chunks = build_chunks(inventory, assessment)
    assessment_id = str(inventory["assessment_id"])
    source_commit = inventory["source_commit"]
    base_url = args.ingest_url[:-len(ASSESSMENT_SUFFIX)]
    total = len(chunks)

    for index, records in enumerate(chunks):
        result = post_json(base_url + CHUNK_PATH, args.token, {
            "assessment_id": assessment_id, "source_commit": source_commit,
            "product": args.product, "chunk_index": index, "total_chunks": total,
            "metadata": metadata, "records": records,
        })
        print(json.dumps({"chunk": index + 1, "total_chunks": total,
                          "packages": len(records["canonical_packages"]),
                          "findings": len(records["findings"]), "response": result}, sort_keys=True))

    result = post_json(base_url + FINALIZE_PATH, args.token, {
        "assessment_id": assessment_id, "expected_chunks": total,
        "expected_packages": len(inventory.get("canonical_packages", [])),
        "expected_outcomes": len(assessment.get("package_query_outcomes", [])),
    })
    print(json.dumps({"assessment_persistence": result}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
