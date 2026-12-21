#!/usr/bin/env python3
"""Query OSV for every canonical package and retain explicit per-package outcomes.

Uses OSV's batch query endpoint, then fetches complete advisory documents so
version applicability can be evaluated against the original affected records.
Retries only transient HTTP 429/5xx and transport failures with bounded backoff.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

OSV_API = "https://api.osv.dev/v1"
ENGINE_VERSION = "1.0.0"
RETRYABLE_STATUS = {429, 500, 502, 503, 504}
SUPPORTED_PURL_TYPES = {
    "alpm", "apk", "cargo", "composer", "conan", "cran", "deb", "gem",
    "go", "hex", "maven", "npm", "nuget", "pypi", "pub", "rpm", "swift",
}


class OsvClientError(RuntimeError):
    pass


def _request_json(url: str, payload: dict | None = None, *, attempts: int = 5,
                  timeout: int = 30, opener=urllib.request.urlopen) -> dict:
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    last_error = None
    for attempt in range(attempts):
        request = urllib.request.Request(url, data=body, headers=headers)
        try:
            with opener(request, timeout=timeout) as response:
                parsed = json.loads(response.read().decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise OsvClientError("OSV returned a non-object JSON response")
                return parsed
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code not in RETRYABLE_STATUS or attempt == attempts - 1:
                raise OsvClientError(f"OSV HTTP {exc.code} for {url}") from exc
            retry_after = exc.headers.get("Retry-After")
            try:
                delay = min(30.0, max(0.0, float(retry_after))) if retry_after else min(16.0, 2 ** attempt)
            except ValueError:
                delay = min(16.0, 2 ** attempt)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt == attempts - 1:
                raise OsvClientError(f"OSV transport failure for {url}: {exc}") from exc
            delay = min(16.0, 2 ** attempt)
        time.sleep(delay + random.uniform(0, min(0.5, delay / 4)))
    raise OsvClientError(f"OSV request failed: {last_error}")


def query_inventory(inventory: dict, *, batch_size: int = 100,
                    attempts: int = 5, timeout: int = 30) -> dict:
    packages = inventory.get("canonical_packages")
    if not isinstance(packages, list):
        raise ValueError("canonical_packages must be an array")

    outcomes: list[dict[str, Any] | None] = [None] * len(packages)
    advisory_cache: dict[str, dict] = {}
    queries: list[dict] = []
    indexes: list[int] = []

    for index, package in enumerate(packages):
        purl, version = package.get("purl"), package.get("version")
        if not isinstance(purl, str) or not purl or not isinstance(version, str) or not version:
            outcomes[index] = {
                "package_id": package.get("package_id"),
                "query_status": "identity_unresolved",
                "reason": "Canonical package is missing a usable PURL or exact installed version.",
                "advisory_ids": [],
                "advisories": [],
                "advisory_fetch_failures": [],
                "advisory_retrieval_status": "not_attempted",
            }
            continue
        purl_type = purl[4:].split("/", 1)[0].lower() if purl.startswith("pkg:") else ""
        if purl_type not in SUPPORTED_PURL_TYPES:
            outcomes[index] = {
                "package_id": package.get("package_id"),
                "query_status": "not_supported",
                "reason": f"PURL type '{purl_type or 'invalid'}' is not supported by the configured OSV identity adapter.",
                "advisory_ids": [],
                "advisories": [],
                "advisory_fetch_failures": [],
                "advisory_retrieval_status": "not_attempted",
            }
            continue
        queries.append({"package": {"purl": purl}, "version": version})
        indexes.append(index)

    for offset in range(0, len(queries), batch_size):
        chunk_queries = queries[offset:offset + batch_size]
        chunk_indexes = indexes[offset:offset + batch_size]
        try:
            response = _request_json(
                f"{OSV_API}/querybatch", {"queries": chunk_queries},
                attempts=attempts, timeout=timeout,
            )
            results = response.get("results")
            if not isinstance(results, list) or len(results) != len(chunk_queries):
                raise OsvClientError("OSV querybatch response count does not match request count")
        except Exception as exc:
            for package_index in chunk_indexes:
                package = packages[package_index]
                outcomes[package_index] = {
                    "package_id": package.get("package_id"),
                    "query_status": "query_failed",
                    "reason": str(exc),
                    "advisory_ids": [],
                    "advisories": [],
                    "advisory_fetch_failures": [],
                    "advisory_retrieval_status": "not_attempted",
                }
            continue

        for package_index, result in zip(chunk_indexes, results):
            package = packages[package_index]
            if not isinstance(result, dict):
                outcomes[package_index] = {
                    "package_id": package.get("package_id"),
                    "query_status": "query_failed",
                    "reason": "Malformed OSV querybatch result.",
                    "advisory_ids": [],
                    "advisories": [],
                    "advisory_fetch_failures": [],
                    "advisory_retrieval_status": "not_attempted",
                }
                continue
            ids = sorted({str(item.get("id")) for item in result.get("vulns", [])
                          if isinstance(item, dict) and item.get("id")})
            advisories, failures = [], []
            for advisory_id in ids:
                if advisory_id not in advisory_cache:
                    try:
                        advisory_cache[advisory_id] = _request_json(
                            f"{OSV_API}/vulns/{advisory_id}",
                            attempts=attempts, timeout=timeout,
                        )
                    except Exception as exc:
                        failures.append({"advisory_id": advisory_id, "reason": str(exc)})
                        continue
                advisories.append(advisory_cache[advisory_id])
            outcomes[package_index] = {
                "package_id": package.get("package_id"),
                "query_status": "query_failed" if failures else "queried",
                "reason": "One or more advisory documents could not be retrieved." if failures else None,
                "advisory_ids": ids,
                "advisories": advisories,
                "advisory_fetch_failures": failures,
                "advisory_retrieval_status": (
                    "not_applicable" if not ids else
                    "partial" if advisories and failures else
                    "failed" if failures else "complete"
                ),
            }

    final = [item for item in outcomes if item is not None]
    if len(final) != len(packages):
        raise RuntimeError("Internal error: not every canonical package received a query outcome")
    counts = {}
    for item in final:
        counts[item["query_status"]] = counts.get(item["query_status"], 0) + 1
    return {
        "schema_version": "1.0",
        "engine": "eosa-direct-osv-query",
        "engine_version": ENGINE_VERSION,
        "assessment_id": inventory.get("assessment_id"),
        "source_commit": inventory.get("source_commit"),
        "summary": {
            "canonical_packages": len(packages),
            "packages_with_outcomes": len(final),
            "query_status_counts": counts,
            "advisories_retrieved": sum(len(item["advisories"]) for item in final),
            "packages_with_partial_advisory_retrieval": sum(item.get("advisory_retrieval_status") == "partial" for item in final),
            "packages_with_failed_advisory_retrieval": sum(item.get("advisory_retrieval_status") == "failed" for item in final),
            "not_supported_packages": counts.get("not_supported", 0),
        },
        "package_results": final,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--attempts", type=int, default=5)
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()
    try:
        inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
        result = query_inventory(inventory, batch_size=args.batch_size,
                                 attempts=args.attempts, timeout=args.timeout)
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(result["summary"], indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"Direct OSV query failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
