#!/usr/bin/env python3
"""Attach complete Syft and direct-OSV evidence to an existing EOSA assessment."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

MAX_EVIDENCE_BYTES = 24 * 1024 * 1024
MAX_HTTP_ATTEMPTS = 5
RETRYABLE_HTTP_STATUSES = {408, 425, 429, 500, 502, 503, 504}
RETRY_BASE_DELAY_SECONDS = 2
RETRY_MAX_DELAY_SECONDS = 20
ASSESSMENT_SUFFIX = "/api/assessments/ingest/github"
EVIDENCE_PATH = "/api/assessments/ingest/evidence/github"


def load(path: str) -> dict:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def post_json(url: str, token: str, payload: dict) -> dict:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_EVIDENCE_BYTES:
        raise ValueError(
            f"Evidence payload is {len(body)} bytes; API safety limit is "
            f"{MAX_EVIDENCE_BYTES}. Refusing to truncate retained evidence."
        )

    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    for attempt in range(1, MAX_HTTP_ATTEMPTS + 1):
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=300) as response:
                result = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            if exc.code not in RETRYABLE_HTTP_STATUSES or attempt == MAX_HTTP_ATTEMPTS:
                raise RuntimeError(f"Evidence ingestion returned HTTP {exc.code}: {detail}") from exc

            retry_after = None
            if exc.headers:
                try:
                    retry_after = float(exc.headers.get("Retry-After", ""))
                except (TypeError, ValueError):
                    pass
            delay = min(
                RETRY_MAX_DELAY_SECONDS,
                max(0.0, retry_after) if retry_after is not None
                else RETRY_BASE_DELAY_SECONDS * (2 ** (attempt - 1)),
            )
            print(
                f"Evidence endpoint returned HTTP {exc.code}; retrying "
                f"attempt {attempt + 1}/{MAX_HTTP_ATTEMPTS} in {delay:g}s.",
                file=sys.stderr,
            )
            time.sleep(delay)
            continue
        except (urllib.error.URLError, TimeoutError) as exc:
            if attempt == MAX_HTTP_ATTEMPTS:
                raise RuntimeError(f"Evidence ingestion request failed after {attempt} attempts: {exc}") from exc
            delay = min(RETRY_MAX_DELAY_SECONDS, RETRY_BASE_DELAY_SECONDS * (2 ** (attempt - 1)))
            print(
                f"Evidence endpoint request failed; retrying "
                f"attempt {attempt + 1}/{MAX_HTTP_ATTEMPTS} in {delay:g}s: {exc}",
                file=sys.stderr,
            )
            time.sleep(delay)
            continue

        if not isinstance(result, dict) or result.get("status") != "evidence_attached":
            raise RuntimeError(f"Dashboard did not confirm evidence persistence: {result!r}")
        return result

    raise RuntimeError("Evidence ingestion exhausted retry attempts without a response")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--query-results", required=True)
    parser.add_argument("--assessment", required=True)
    parser.add_argument("--product", required=True)
    parser.add_argument("--ingest-url", default=os.environ.get("EOSA_INGEST_URL"))
    parser.add_argument("--token", default=os.environ.get("EOSA_INGEST_TOKEN"))
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    if not args.ingest_url or not args.token:
        raise ValueError("EOSA_INGEST_URL and EOSA_INGEST_TOKEN are required")
    if not args.ingest_url.endswith(ASSESSMENT_SUFFIX):
        raise ValueError(f"EOSA_INGEST_URL must end with {ASSESSMENT_SUFFIX}")
    if not args.product or len(args.product) > 200:
        raise ValueError("Product name must contain 1–200 characters")

    sbom = load(args.sbom)
    inventory = load(args.inventory)
    query = load(args.query_results)
    assessment = load(args.assessment)

    assessment_id = str(inventory.get("assessment_id") or "")
    source_commit = str(inventory.get("source_commit") or "")
    if not assessment_id or not source_commit:
        raise ValueError("Canonical inventory is missing assessment identity")
    for label, document in (("OSV query results", query), ("vulnerability assessment", assessment)):
        if str(document.get("assessment_id") or "") != assessment_id:
            raise ValueError(f"{label} assessment_id does not match canonical inventory")
        if str(document.get("source_commit") or "").lower() != source_commit.lower():
            raise ValueError(f"{label} source_commit does not match canonical inventory")
    if not isinstance(sbom.get("components"), list):
        raise ValueError("Syft SBOM must contain a components array")

    packages = inventory.get("canonical_packages")
    results = query.get("package_results")
    if not isinstance(packages, list) or not isinstance(results, list):
        raise ValueError("Canonical packages and OSV package_results must be arrays")
    expected = [item.get("package_id") for item in packages]
    actual = [item.get("package_id") for item in results]
    if (None in expected or len(set(expected)) != len(expected)
            or len(actual) != len(expected) or len(set(actual)) != len(actual)
            or set(actual) != set(expected)):
        raise ValueError("OSV evidence must cover every canonical package exactly once")

    evidence_document = {
        "sbom": sbom,
        "reconciliation": {
            "summary": inventory.get("summary", {}),
            "generation": inventory.get("generation", {}),
        },
        "normalisation": assessment,
        "osv_advisory_evidence": query,
        "evidence_origin": "EOSA unified assessment Stage 4",
    }
    payload = {
        "assessment_id": assessment_id,
        "source_commit": source_commit,
        "product": args.product,
        "evidence_document": evidence_document,
    }

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    size = output.stat().st_size
    if size > MAX_EVIDENCE_BYTES:
        output.unlink(missing_ok=True)
        raise ValueError(
            f"Evidence document is {size} bytes; API safety limit is "
            f"{MAX_EVIDENCE_BYTES}. No evidence was uploaded."
        )

    print(
        f"Uploading evidence for {assessment_id}: "
        f"{len(sbom['components'])} SBOM components, "
        f"{len(packages)} OSV package results, "
        f"{len(assessment.get('findings', []))} findings, {size} bytes."
    )
    base_url = args.ingest_url[:-len(ASSESSMENT_SUFFIX)]
    result = post_json(base_url + EVIDENCE_PATH, args.token, payload)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Evidence ingestion failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
