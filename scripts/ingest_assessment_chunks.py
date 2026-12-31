#!/usr/bin/env python3
"""Upload canonical inventory and OSV assessment as byte-bounded API chunks."""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ASSESSMENT_SUFFIX = "/api/assessments/ingest/github"
CHUNK_PATH = "/api/assessments/ingest/github/chunk"
FINALIZE_PATH = "/api/assessments/ingest/github/finalize"
# Dashboard endpoint accepts 8 MiB. Stay below that to leave room for proxy/
# framework overhead and avoid relying on the server's hard request ceiling.
MAX_CHUNK_BYTES = 6 * 1024 * 1024
MAX_PRODUCT_LENGTH = 200
MAX_CHUNK_INDEX = 1999
MAX_TOTAL_CHUNKS = 2000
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
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            result = json.loads(response.read().decode("utf-8"))
            return result, len(body), time.monotonic() - started
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Dashboard returned HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise RuntimeError(f"Dashboard request failed after {time.monotonic() - started:.1f}s: {exc}") from exc


def strip_records(document, array_keys):
    return {key: value for key, value in document.items() if key not in array_keys}


def build_chunks(inventory, assessment, max_bytes=MAX_CHUNK_BYTES, progress=None, provenance=None):
    """Pack records by serialized byte size using incremental size accounting.

    Each record is JSON-encoded once. Adding a record updates the current
    envelope size by its encoded byte length plus an optional array comma.
    This avoids repeatedly serializing an ever-growing chunk for every record.
    Related arrays may land in different chunks; the finalizer joins all chunks
    before validating package/outcome coverage and foreign-key references.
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
    if provenance:
        metadata["source_provenance"] = provenance

    def empty_records():
        return {key: [] for key in RECORD_KEYS}

    def envelope(records):
        return {
            "assessment_id": str(inventory.get("assessment_id", "")),
            "source_commit": inventory.get("source_commit", ""),
            "product": "X" * MAX_PRODUCT_LENGTH,
            "chunk_index": MAX_CHUNK_INDEX,
            "total_chunks": MAX_TOTAL_CHUNKS,
            "metadata": metadata,
            "records": records,
        }

    # The envelope with empty arrays is the fixed per-chunk byte cost.
    base_size = len(encode(envelope(empty_records())))
    if base_size > max_bytes:
        raise ValueError(
            f"Chunk metadata alone requires {base_size} bytes, exceeding the {max_bytes}-byte budget"
        )

    chunks = []
    current = empty_records()
    current_size = base_size
    record_count = 0

    def flush():
        nonlocal current, current_size
        if any(current[key] for key in RECORD_KEYS):
            chunks.append(current)
            current = empty_records()
            current_size = base_size

    def append_record(key, record):
        nonlocal current_size, record_count
        encoded_record = encode(record)
        comma_bytes = 1 if current[key] else 0
        added_size = len(encoded_record) + comma_bytes
        if current_size + added_size > max_bytes:
            flush()
            added_size = len(encoded_record)
            if current_size + added_size > max_bytes:
                raise ValueError(
                    f"A single {key} record requires {base_size + len(encoded_record)} bytes, "
                    f"exceeding the {max_bytes}-byte chunk budget; record cannot be safely split"
                )
        current[key].append(record)
        current_size += added_size
        record_count += 1
        if progress and record_count % 1000 == 0:
            progress(f"Packed {record_count} records into {len(chunks) + 1} chunks so far")

    sources = (
        ("canonical_packages", packages),
        ("package_observations", inventory.get("package_observations", [])),
        ("package_module_associations", inventory.get("package_module_associations", [])),
        ("findings", assessment.get("findings", [])),
        ("package_query_outcomes", outcomes),
        ("unmatched_observations", assessment.get("unmatched_observations", [])),
    )
    for key, records in sources:
        if progress:
            progress(f"Packing {len(records)} {key} records")
        for record in records:
            append_record(key, record)
    flush()

    if not chunks:
        chunks.append(empty_records())
    if len(chunks) > MAX_TOTAL_CHUNKS:
        raise ValueError(f"Assessment requires {len(chunks)} chunks; dashboard maximum is {MAX_TOTAL_CHUNKS}")

    # Exact final serialization is performed once per completed chunk.
    for index, records in enumerate(chunks):
        actual = {
            "assessment_id": str(inventory.get("assessment_id", "")),
            "source_commit": inventory.get("source_commit", ""),
            "product": "X" * MAX_PRODUCT_LENGTH,
            "chunk_index": index,
            "total_chunks": len(chunks),
            "metadata": metadata,
            "records": records,
        }
        size = len(encode(actual))
        if size > max_bytes:
            raise ValueError(f"Packed chunk {index} is {size} bytes; budget is {max_bytes}")
    return metadata, chunks


def log(message):
    print(message, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--assessment", required=True)
    parser.add_argument("--product", required=True)
    parser.add_argument("--source-repository", default=os.environ.get("SOURCE_REPOSITORY", ""))
    parser.add_argument("--source-ref", default=os.environ.get("SOURCE_REF", ""))
    parser.add_argument("--source-ref-type", default=os.environ.get("SOURCE_REF_TYPE", ""))
    parser.add_argument("--source-branch", default=os.environ.get("SOURCE_BRANCH", ""))
    parser.add_argument("--ingest-url", default=os.environ.get("EOSA_INGEST_URL"))
    parser.add_argument("--token", default=os.environ.get("EOSA_INGEST_TOKEN"))
    args = parser.parse_args()
    if not args.ingest_url or not args.token:
        raise ValueError("EOSA_INGEST_URL and EOSA_INGEST_TOKEN are required")
    if not args.ingest_url.endswith(ASSESSMENT_SUFFIX):
        raise ValueError(f"EOSA_INGEST_URL must end with {ASSESSMENT_SUFFIX}")
    if len(args.product) > MAX_PRODUCT_LENGTH:
        raise ValueError(f"Product name exceeds the {MAX_PRODUCT_LENGTH}-character API limit")

    log("Loading canonical inventory and vulnerability assessment")
    inventory, assessment = load(args.inventory), load(args.assessment)
    if inventory.get("assessment_id") != assessment.get("assessment_id"):
        raise ValueError("Assessment and inventory IDs do not match")
    if inventory.get("source_commit") != assessment.get("source_commit"):
        raise ValueError("Assessment and inventory source commits do not match")

    log(
        "Preparing upload: "
        f"{len(inventory.get('canonical_packages', []))} packages, "
        f"{len(assessment.get('findings', []))} findings, "
        f"{len(assessment.get('package_query_outcomes', []))} query outcomes"
    )
    provenance = {
        "source_repository": args.source_repository, "source_ref": args.source_ref,
        "source_ref_type": args.source_ref_type, "source_branch": args.source_branch,
    } if args.source_repository or args.source_ref or args.source_ref_type or args.source_branch else None
    metadata, chunks = build_chunks(
        inventory, assessment, progress=lambda message: log(message), provenance=provenance
    )
    assessment_id = str(inventory["assessment_id"])
    source_commit = inventory["source_commit"]
    base_url = args.ingest_url[:-len(ASSESSMENT_SUFFIX)]
    total = len(chunks)
    log(f"Chunk construction complete: {total} chunks; beginning dashboard upload")

    for index, records in enumerate(chunks):
        payload = {
            "assessment_id": assessment_id, "source_commit": source_commit,
            "product": args.product, "chunk_index": index, "total_chunks": total,
            "metadata": metadata, "records": records,
        }
        body_bytes = len(encode(payload))
        log(f"Uploading chunk {index + 1}/{total} ({body_bytes} bytes)")
        result, sent_bytes, elapsed = post_json(
            base_url + CHUNK_PATH, args.token, payload
        )
        log(json.dumps({
            "chunk": index + 1, "total_chunks": total, "request_bytes": sent_bytes,
            "elapsed_seconds": round(elapsed, 2),
            "packages": len(records["canonical_packages"]),
            "findings": len(records["findings"]), "response": result,
        }, sort_keys=True))

    finalize_payload = {
        "assessment_id": assessment_id,
        "expected_chunks": total,
        "expected_packages": len(inventory.get("canonical_packages", [])),
        "expected_outcomes": len(assessment.get("package_query_outcomes", [])),
    }
    log(f"All {total} chunks accepted; requesting dashboard finalization")
    result, _, elapsed = post_json(
        base_url + FINALIZE_PATH, args.token, finalize_payload
    )
    log(json.dumps({
        "assessment_persistence": result,
        "finalize_elapsed_seconds": round(elapsed, 2),
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
