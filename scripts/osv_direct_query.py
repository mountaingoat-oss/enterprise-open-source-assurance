#!/usr/bin/env python3
"""Query OSV for every canonical package and retain explicit per-package outcomes.

Uses OSV's batch query endpoint, then fetches complete advisory documents so
version applicability can be evaluated against the original affected records.
Retries only transient HTTP 429/5xx and transport failures with bounded backoff.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import unquote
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


def _purl_version(purl: str) -> str | None:
    """Return the decoded version component of a PURL, if present."""
    without_subpath = purl.split("#", 1)[0]
    without_qualifiers = without_subpath.split("?", 1)[0]
    package_component = without_qualifiers.rsplit("/", 1)[-1]
    if "@" not in package_component:
        return None
    return unquote(package_component.rsplit("@", 1)[1])


def _purl_has_version(purl: str) -> bool:
    return _purl_version(purl) is not None


def _osv_query_for_package(purl: str, version: str) -> dict[str, Any]:
    """Build a query using exactly one of versioned-PURL or top-level version.

    OSV rejects a request that supplies both a versioned PURL and a separate
    top-level version (HTTP 400). Preserve the canonical PURL as-is.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        raise ValueError("PURL must use the canonical pkg: scheme")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("An exact installed version is required for an OSV query")
    embedded_version = _purl_version(purl)
    if embedded_version is not None and embedded_version != version:
        raise ValueError(
            f"PURL version '{embedded_version}' conflicts with inventory version '{version}'"
        )
    query: dict[str, Any] = {"package": {"purl": purl}}
    if embedded_version is None:
        query["version"] = version
    return query


def query_inventory(inventory: dict, *, batch_size: int = 100,
                    attempts: int = 5, timeout: int = 30) -> dict:
    packages = inventory.get("canonical_packages")
    if not isinstance(packages, list):
        raise ValueError("canonical_packages must be an array")
    if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size < 1:
        raise ValueError("batch_size must be a positive integer")

    outcomes: list[dict[str, Any] | None] = [None] * len(packages)
    advisory_cache: dict[str, dict] = {}
    queries: list[dict] = []
    indexes: list[int] = []

    for index, package in enumerate(packages):
        if package.get("exposure_status") == "omitted_dependency" or package.get("dependency_presence") == "omitted_only":
            outcomes[index] = {
                "package_id": package.get("package_id"),
                "query_status": "omitted_dependency",
                "reason": "Maven occurrence evidence shows this version is omitted in every associated module; retained in inventory but excluded from active vulnerability findings.",
                "advisory_ids": [],
                "advisories": [],
                "advisory_fetch_failures": [],
                "advisory_retrieval_status": "not_applicable",
            }
            continue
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
        try:
            query = _osv_query_for_package(purl, version)
        except ValueError as exc:
            outcomes[index] = {
                "package_id": package.get("package_id"),
                "query_status": "identity_unresolved",
                "reason": str(exc),
                "advisory_ids": [],
                "advisories": [],
                "advisory_fetch_failures": [],
                "advisory_retrieval_status": "not_attempted",
            }
            continue
        queries.append(query)
        indexes.append(index)

    for offset in range(0, len(queries), batch_size):
        chunk_queries = queries[offset:offset + batch_size]
        chunk_indexes = indexes[offset:offset + batch_size]
        pending = list(zip(chunk_indexes, chunk_queries))
        advisory_ids_by_index: dict[int, set[str]] = {index: set() for index in chunk_indexes}
        query_failures: dict[int, str] = {}
        seen_page_tokens: dict[int, set[str]] = {index: set() for index in chunk_indexes}

        # OSV querybatch pagination is per result. Follow-up requests contain
        # only the original queries whose results supplied next_page_token.
        while pending:
            try:
                response = _request_json(
                    f"{OSV_API}/querybatch",
                    {"queries": [query for _, query in pending]},
                    attempts=attempts, timeout=timeout,
                )
                results = response.get("results")
                if not isinstance(results, list) or len(results) != len(pending):
                    raise OsvClientError("OSV querybatch response count does not match request count")
            except Exception as exc:
                for package_index, _ in pending:
                    query_failures[package_index] = str(exc)
                break

            next_pending = []
            for (package_index, query), result in zip(pending, results):
                if not isinstance(result, dict):
                    query_failures[package_index] = "Malformed OSV querybatch result."
                    continue
                vulns = result.get("vulns", [])
                if not isinstance(vulns, list):
                    query_failures[package_index] = "Malformed OSV querybatch vulnerabilities list."
                    continue
                malformed_vuln = any(
                    not isinstance(item, dict) or not isinstance(item.get("id"), str)
                    or not item.get("id", "").strip()
                    for item in vulns
                )
                if malformed_vuln:
                    query_failures[package_index] = "Malformed OSV advisory reference (missing string id)."
                    continue
                advisory_ids_by_index[package_index].update(item["id"] for item in vulns)
                page_token = result.get("next_page_token")
                if page_token:
                    token = str(page_token)
                    if token in seen_page_tokens[package_index]:
                        query_failures[package_index] = "OSV repeated a querybatch pagination token."
                        continue
                    seen_page_tokens[package_index].add(token)
                    next_query = dict(query)
                    next_query["page_token"] = token
                    next_pending.append((package_index, next_query))
            pending = next_pending

        for package_index in chunk_indexes:
            package = packages[package_index]
            ids = sorted(advisory_ids_by_index[package_index])
            advisories, failures = [], []
            for advisory_id in ids:
                if advisory_id not in advisory_cache:
                    try:
                        document = _request_json(
                            f"{OSV_API}/vulns/{advisory_id}",
                            attempts=attempts, timeout=timeout,
                        )
                        if document.get("id") != advisory_id:
                            raise OsvClientError(
                                f"OSV advisory ID mismatch: requested {advisory_id}, "
                                f"received {document.get('id')!r}"
                            )
                        advisory_cache[advisory_id] = {"ok": True, "document": document}
                    except Exception as exc:
                        advisory_cache[advisory_id] = {"ok": False, "reason": str(exc)}
                cached = advisory_cache[advisory_id]
                if cached["ok"]:
                    advisories.append(cached["document"])
                else:
                    failures.append({"advisory_id": advisory_id, "reason": cached["reason"]})
            query_failed = package_index in query_failures
            outcomes[package_index] = {
                "package_id": package.get("package_id"),
                "query_status": "query_failed" if query_failed or failures else "queried",
                "reason": query_failures.get(package_index) or (
                    "One or more advisory documents could not be retrieved." if failures else None
                ),
                "query_evidence": {
                    "source": "OSV.dev",
                    "endpoint": "/v1/querybatch",
                    "package_purl": package.get("purl"),
                    "inventory_version": package.get("version"),
                    "version_location": "purl" if _purl_has_version(package.get("purl", "")) else "query.version",
                    "pagination_complete": package_index not in query_failures,
                    "advisory_documents_verified": len(advisories),
                    "advisory_documents_failed": len(failures),
                },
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
