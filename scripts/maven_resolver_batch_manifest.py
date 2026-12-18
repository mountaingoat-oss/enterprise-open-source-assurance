#!/usr/bin/env python3
"""Create a deterministic matrix manifest for parallel NiFi Maven resolution."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

try:
    from scripts.maven_dependency_graph import discover_poms, module_coordinates
    from scripts.maven_transitive_resolver import module_selector, select_modules
except ImportError:
    from maven_dependency_graph import discover_poms, module_coordinates
    from maven_transitive_resolver import module_selector, select_modules


def partition(items: list[str], batch_count: int) -> list[list[str]]:
    if batch_count < 1:
        raise ValueError("batch_count must be at least 1")
    count = min(batch_count, len(items))
    if not count:
        return []
    quotient, remainder = divmod(len(items), count)
    batches, offset = [], 0
    for index in range(count):
        size = quotient + (1 if index < remainder else 0)
        batches.append(items[offset:offset + size])
        offset += size
    return batches


def build_manifest(root_pom: Path, requested: str | None, max_modules: int,
                   batch_count: int, source_commit: str) -> dict:
    root_pom = root_pom.resolve()
    discovered = discover_poms(root_pom)
    selected = select_modules(discovered, requested)
    if not (requested and requested.strip()) and max_modules > 0:
        selected = discovered[:max_modules]
    selectors = [module_selector(root_pom, pom) for pom in selected]
    batches = [
        {"batch": index, "batch_id": f"batch-{index:02d}", "modules": modules}
        for index, modules in enumerate(partition(selectors, batch_count), 1)
    ]
    return {
        "schema_version": "1.0",
        "source_commit": source_commit,
        "modules_discovered": len(discovered),
        "modules_selected": len(selectors),
        "batch_count": len(batches),
        "selected_module_selectors": selectors,
        "batches": batches,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pom", default="pom.xml")
    parser.add_argument("--output", default="module-manifest.json")
    parser.add_argument("--modules", default="")
    parser.add_argument("--max-modules", type=int, default=0)
    parser.add_argument("--batches", type=int, default=20)
    parser.add_argument("--source-commit", required=True)
    args = parser.parse_args()
    manifest = build_manifest(Path(args.pom), args.modules, args.max_modules,
                              args.batches, args.source_commit)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    matrix = {"include": [
        {"batch": item["batch"], "batch_id": item["batch_id"],
         "modules": ",".join(item["modules"])}
        for item in manifest["batches"]
    ]}
    matrix_json = json.dumps(matrix, separators=(",", ":"))
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as stream:
            stream.write(f"matrix={matrix_json}\n")
            stream.write(f"module_count={manifest['modules_selected']}\n")
            stream.write(f"batch_count={manifest['batch_count']}\n")
    print(f"Discovered {manifest['modules_discovered']} modules; "
          f"selected {manifest['modules_selected']} into {manifest['batch_count']} batches.")
    for batch in manifest["batches"]:
        print(f"{batch['batch_id']}: {len(batch['modules'])} modules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
