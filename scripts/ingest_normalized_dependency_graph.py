#!/usr/bin/env python3
"""Upload normalized ecosystem graphs through bounded chunk/finalize requests."""
import argparse
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

MAX_CHUNK_BYTES = 2 * 1024 * 1024
INGEST_SUFFIX = "/api/assessments/ingest/github"


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def post(url, token, document):
    body = encode(document)
    if len(body) > MAX_CHUNK_BYTES + 128 * 1024:
        raise ValueError(f"Request exceeds safe upload size: {len(body)} bytes")
    request = urllib.request.Request(
        url, data=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Dashboard returned HTTP {exc.code}: {detail}") from exc


def make_chunks(graph):
    arrays = {key: graph.get(key, []) for key in ("modules", "nodes", "edges")}
    metadata = {key: value for key, value in graph.items() if key not in arrays}
    chunks = []
    current = {"modules": [], "nodes": [], "edges": []}

    def envelope(part, index=0, total=1):
        return {
            "assessment_id": graph["assessment_id"],
            "ecosystem": graph["ecosystem"],
            "source_commit": graph["source_commit"],
            "product": graph["product"],
            "chunk_index": index,
            "total_chunks": total,
            "graph_metadata": metadata,
            **part,
        }

    for collection in ("modules", "nodes", "edges"):
        items = arrays[collection]
        print(f"Chunking {collection}: {len(items)} records", flush=True)
        for item_index, item in enumerate(items, start=1):
            if item_index == 1 or item_index % 10000 == 0 or item_index == len(items):
                print(f"Chunking {collection}: {item_index}/{len(items)} records", flush=True)
            candidate = {key: list(value) for key, value in current.items()}
            candidate[collection].append(item)
            if len(encode(envelope(candidate))) > MAX_CHUNK_BYTES:
                if not any(current.values()):
                    raise ValueError(f"One {collection} record exceeds the chunk limit")
                chunks.append(current)
                current = {"modules": [], "nodes": [], "edges": []}
                current[collection].append(item)
                if len(encode(envelope(current))) > MAX_CHUNK_BYTES:
                    raise ValueError(f"One {collection} record exceeds the chunk limit")
            else:
                current = candidate
    if any(current.values()) or not chunks:
        chunks.append(current)
    return metadata, chunks


def get_status(url, token):
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Dashboard status returned HTTP {exc.code}: {detail}") from exc


def report(message):
    print(message, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(message + "\\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph", action="append", required=True)
    parser.add_argument("--ingest-url", default=os.environ.get("EOSA_INGEST_URL"))
    parser.add_argument("--token", default=os.environ.get("EOSA_INGEST_TOKEN"))
    args = parser.parse_args()
    if not args.ingest_url or not args.token:
        raise ValueError("EOSA_INGEST_URL and EOSA_INGEST_TOKEN are required")
    if not args.ingest_url.endswith(INGEST_SUFFIX):
        raise ValueError(f"EOSA_INGEST_URL must end with {INGEST_SUFFIX}")
    base = args.ingest_url[:-len(INGEST_SUFFIX)]

    graphs = [json.loads(Path(path).read_text(encoding="utf-8")) for path in args.graph]
    for path, graph in zip(args.graph, graphs):
        started = time.monotonic()
        if graph.get("collection_status") != "complete":
            raise ValueError(f"Refusing to upload incomplete graph: {path}")
        report(f"::notice::Preparing normalized graph: {path} ({graph['ecosystem']})")
        report(f"Prepared graph {graph['ecosystem']}: {len(graph.get('modules', []))} modules, {len(graph.get('nodes', []))} nodes, {len(graph.get('edges', []))} edges.")
        metadata, chunks = make_chunks(graph)
        report(f"Prepared {len(chunks)} bounded chunks for {graph['ecosystem']}; beginning upload.")
        for index, part in enumerate(chunks):
            chunk_started = time.monotonic()
            result = post(base + "/api/graphs/normalized/ingest/chunk", args.token,
                          envelope_for(graph, metadata, part, index, len(chunks)))
            elapsed = time.monotonic() - chunk_started
            report(f"::notice::Normalized graph {graph['ecosystem']}: persisted chunk {index + 1}/{len(chunks)} in {elapsed:.1f}s (duplicate={result.get('duplicate', False)}).")
            status = get_status(
                base + f"/api/graphs/normalized/ingest/status/{graph['assessment_id']}",
                args.token,
            )
            ecosystem_status = status.get("graphs", {}).get(graph["ecosystem"], {})
            report(f"Backend status: {graph['ecosystem']} {ecosystem_status.get('status', 'unknown')} — {ecosystem_status.get('staged_chunks', 0)}/{ecosystem_status.get('expected_chunks', len(chunks))} chunks persisted.")
        report(f"Finalizing {graph['ecosystem']} after {len(chunks)} chunks.")
        result = post(base + "/api/graphs/normalized/ingest/finalize", args.token, {
            "assessment_id": graph["assessment_id"],
            "ecosystem": graph["ecosystem"],
            "expected_chunks": len(chunks),
        })
        elapsed = time.monotonic() - started
        report(f"::notice::Normalized graph {graph['ecosystem']} finalized: {result.get('modules', 0)} modules, {result.get('nodes', 0)} nodes, {result.get('edges', 0)} edges.")
        report(f"Completed {graph['ecosystem']} in {elapsed:.1f}s; backend status: completed.")

    # Submit a single asynchronous K3s rebuild after all graph ecosystems are finalized.
    assessment_ids = {str(graph['assessment_id']) for graph in graphs}
    if len(assessment_ids) != 1:
        raise ValueError('All normalized graphs must share one assessment_id')
    assessment_id = next(iter(assessment_ids))
    result = post(base + '/api/graphs/normalized/ingest/backfill', args.token,
                  {'assessment_id': assessment_id})
    report('Dependency-path read-model Job: ' + str(result.get('status')) +
           ' (job=' + str(result.get('job_name', 'existing')) + ').')

def envelope_for(graph, metadata, part, index, total):
    return {
        "assessment_id": graph["assessment_id"],
        "ecosystem": graph["ecosystem"],
        "source_commit": graph["source_commit"],
        "product": graph["product"],
        "chunk_index": index,
        "total_chunks": total,
        "graph_metadata": metadata,
        **part,
    }


if __name__ == "__main__":
    main()
