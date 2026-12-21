#!/usr/bin/env python3
"""Persist a complete Maven graph through EOSA's bounded chunk/finalize API."""
import argparse
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

INGEST_SUFFIX = "/api/assessments/ingest/github"
CHUNK_PATH = "/api/graphs/ingest/github/chunk"
FINALIZE_PATH = "/api/graphs/ingest/github/finalize"
MAX_CHUNK_BYTES = 3 * 1024 * 1024


def post_json(url, token, document):
    body = json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url, data=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            result = json.loads(response.read().decode("utf-8"))
            if response.status < 200 or response.status >= 300:
                raise RuntimeError(f"Dashboard returned HTTP {response.status}: {result}")
            return result
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Dashboard returned HTTP {exc.code}: {detail}") from exc


def make_chunks(modules, base, assessment_id, source_commit, product):
    chunks, current = [], []
    for module in modules:
        candidate = current + [module]
        envelope = {**base, "assessment_id": assessment_id, "source_commit": source_commit,
                    "product": product, "chunk_index": 0, "total_chunks": 1,
                    "module_results": candidate, "nodes": [], "edges": []}
        size = len(json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        if size > MAX_CHUNK_BYTES and not current:
            raise ValueError(f"Single graph module exceeds {MAX_CHUNK_BYTES} byte chunk limit: {module.get('module_selector')}")
        if size > MAX_CHUNK_BYTES:
            chunks.append(current)
            current = [module]
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph", required=True)
    parser.add_argument("--assessment-id", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--product", required=True)
    parser.add_argument("--ingest-url", default=os.environ.get("EOSA_INGEST_URL"))
    parser.add_argument("--token", default=os.environ.get("EOSA_INGEST_TOKEN"))
    args = parser.parse_args()
    if not args.ingest_url or not args.token:
        raise ValueError("EOSA_INGEST_URL and EOSA_INGEST_TOKEN are required")
    if not args.ingest_url.endswith(INGEST_SUFFIX):
        raise ValueError(f"EOSA_INGEST_URL must end with {INGEST_SUFFIX}")

    graph = json.loads(Path(args.graph).read_text(encoding="utf-8"))
    if graph.get("source_commit") != args.source_commit:
        raise ValueError("Graph source commit does not match pinned assessment commit")
    if graph.get("collection_status") != "complete":
        raise ValueError("Only complete dependency graphs can be persisted")
    modules = graph.get("module_results")
    if not isinstance(modules, list) or not modules:
        raise ValueError("Complete Maven graph must contain module_results")
    if graph.get("modules_failed") != 0 or graph.get("integrity_errors"):
        raise ValueError("Graph has failed modules or integrity errors")

    metadata = {key: value for key, value in graph.items()
                if key not in {"module_results", "nodes", "edges", "graph_sha256"}}
    chunks = make_chunks(modules, metadata, args.assessment_id,
                         args.source_commit, args.product)
    base_url = args.ingest_url[:-len(INGEST_SUFFIX)]
    total = len(chunks)
    for index, chunk in enumerate(chunks):
        envelope = {
            "assessment_id": args.assessment_id,
            "source_commit": args.source_commit,
            "product": args.product,
            "chunk_index": index,
            "total_chunks": total,
            "graph_metadata": metadata,
            "module_results": chunk,
            "nodes": [],
            "edges": [],
        }
        result = post_json(base_url + CHUNK_PATH, args.token, envelope)
        print(json.dumps({"chunk": index + 1, "total_chunks": total,
                          "modules": len(chunk), "response": result}, sort_keys=True))

    result = post_json(base_url + FINALIZE_PATH, args.token, {
        "assessment_id": args.assessment_id,
        "product": args.product,
        "expected_modules": len(modules),
    })
    print(json.dumps({"graph_persistence": result}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
