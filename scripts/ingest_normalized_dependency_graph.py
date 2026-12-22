#!/usr/bin/env python3
"""Upload normalized ecosystem graph documents to the EOSA dashboard."""
import argparse
import json
import os
import urllib.error
import urllib.request
from pathlib import Path


def post(url: str, token: str, graph: dict) -> dict:
    body = json.dumps(graph, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url, data=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Dashboard returned HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph", action="append", required=True)
    parser.add_argument("--ingest-url", default=os.environ.get("EOSA_INGEST_URL"))
    parser.add_argument("--token", default=os.environ.get("EOSA_INGEST_TOKEN"))
    args = parser.parse_args()
    if not args.ingest_url or not args.token:
        raise ValueError("EOSA_INGEST_URL and EOSA_INGEST_TOKEN are required")
    suffix = "/api/assessments/ingest/github"
    if not args.ingest_url.endswith(suffix):
        raise ValueError(f"EOSA_INGEST_URL must end with {suffix}")
    base = args.ingest_url[:-len(suffix)]
    for path in args.graph:
        graph = json.loads(Path(path).read_text(encoding="utf-8"))
        result = post(base + "/api/graphs/normalized/ingest", args.token, graph)
        print(json.dumps({"file": path, "result": result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
