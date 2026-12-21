#!/usr/bin/env python3
"""Upload canonical inventory and OSV assessment as byte-bounded API chunks."""
import argparse
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

ASSESSMENT_SUFFIX = "/api/assessments/ingest/github"
CHUNK_PATH = "/api/assessments/ingest/github/chunk"
FINALIZE_PATH = "/api/assessments/ingest/github/finalize"
# Dashboard endpoint accepts 8 MiB. Stay below that to leave room for proxy/
# framework overhead and avoid relying on the server's hard request ceiling.
MAX_CHUNK_BYTES = 6 * 1024 * 1024
RECORD_KEYS = (
    "canonical_packages",
    "package_observations",
    "package_module_associations",
    "findings",
    "package_query_outcomes",
    "unmatched_observations",
)


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def encode(payload):
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def post_json(url, token, payload):
    body = encode(payload)
    if len(body) > MAX_CHUNK_BYTES:
        raise ValueError(f"Chunk is {len(body)} bytes; client limit is {MAX_CHUNK_BYTES}")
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


def build_chunks(inventory, assessment, max_bytes=MAX_CHUNK_BYTES):
    """Pack records by actual JSON envelope size, never by package count.

    Related record arrays are deliberately allowed to land in different chunks.
    The finalizer joins all chunks before validating package/outcome coverage and
    foreign-key references. This also handles a single package with thousands
    of advisories without forcing all of its findings into one request.
    """
    packages = inventory.get("canonical_packages", [])
    outcomes = assessment.get("package_query_outcomes", [])
    package_ids = [item.get("package_id") for item in packages]
    outcome_ids = [item.get("package_id") for item in outcomes]
    if (len(package_ids) != len(outcome_ids) or len(set(package_ids)) != len(package_ids)
            or len(set(outcome_ids)) != len(outcome_ids) or set(package_ids) != set(outcome_ids)):
        raise ValueError("Every canonical package must have exactly one OSV query outcome")

    inventory_arrays = {"canonical_packages", "package_observations", "package_module_associations"}
    assessment_arrays = {"findings", "package_query_outcomes", "unmatched_observations"}
    metadata = {
        "inventory_metadata": strip_records(inventory, inventory_arrays),
        "assessment_metadata": strip_records(assessment, assessment_arrays),
    }
    empty_records = {key: [] for key in RECORD_KEYS}
    chunks = []

    def new_chunk():
        return {key: [] for key in RECORD_KEYS}

    current = new_chunk()

    def envelope(records, index):
        # Use the largest allowed index/total representation while packing so
        # the final serialized body cannot grow past the tested byte budget.
        return {
            "assessment_id": str(inventory.get("assessment_id", "")),
            "source_commit": inventory.get("source_commit", ""),
            "product": "X" * 200,
            "chunk_index": 1999,
            "total_chunks": 2000,
            "metadata": metadata,
            "records": records,
        }

    def flush():
        nonlocal current
        if any(current[key] for key in RECORD_KEYS):
            chunks.append(current)
            current = new_chunk()

    def append_record(key, record):
        current[key].append(record)
        size = len(encode(envelope(current, len(chunks))))
        if size <= max_bytes:
            return
        current[key].pop()
        if any(current[name] for name in RECORD_KEYS):
            flush()
        current[key].append(record)
        size = len(encode(envelope(current, len(chunks))))
        if size > max_bytes:
            current[key].pop()
            raise ValueError(
                f"A single {key} record requires {size} bytes, exceeding the "
                f"{max_bytes}-byte chunk budget; record cannot be safely split"
            )

    # Place canonical identities first, then all other evidence arrays. Their
    # array order is preserved within each collection across ordered chunks.
    sources = (
        ("canonical_packages", packages),
        ("package_observations", inventory.get("package_observations", [])),
        ("package_module_associations", inventory.get("package_module_associations", [])),
        ("findings", assessment.get("findings", [])),
        ("package_query_outcomes", outcomes),
        ("unmatched_observations", assessment.get("unmatched_observations", [])),
    )
    for key, records in sources:
        for record in records:
            append_record(key, record)
    flush()

    if not chunks:
        chunks.append(empty_records)
    if len(chunks) > 2000:
        raise ValueError(f"Assessment requires {len(chunks)} chunks; dashboard maximum is 2000")

    # Confirm exact final envelope sizes using actual indexes and total count.
    for index, records in enumerate(chunks):
        actual = {
            "assessment_id": str(inventory.get("assessment_id", "")),
            "source_commit": inventory.get("source_commit", ""),
            "product": "X" * 200,
            "chunk_index": index,
            "total_chunks": len(chunks),
            "metadata": metadata,
            "records": records,
        }
        size = len(encode(actual))
        if size > max_bytes:
            raise ValueError(f"Packed chunk {index} is {size} bytes; budget is {max_bytes}")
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
        payload = {
            "assessment_id": assessment_id, "source_commit": source_commit,
            "product": args.product, "chunk_index": index, "total_chunks": total,
            "metadata": metadata, "records": records,
        }
        body_bytes = len(encode(payload))
        result = post_json(base_url + CHUNK_PATH, args.token, payload)
        print(json.dumps({
            "chunk": index + 1, "total_chunks": total, "request_bytes": body_bytes,
            "packages": len(records["canonical_packages"]),
            "findings": len(records["findings"]), "response": result,
        }, sort_keys=True))

    result = post_json(base_url + FINALIZE_PATH, args.token, {
        "assessment_id": assessment_id, "expected_chunks": total,
        "expected_packages": len(packages := inventory.get("canonical_packages", [])),
        "expected_outcomes": len(assessment.get("package_query_outcomes", [])),
    })
    print(json.dumps({"assessment_persistence": result}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
