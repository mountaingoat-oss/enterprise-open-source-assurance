"""Run one historical dependency-path read-model backfill outside the API process.

The CLI deliberately reuses the API's canonical rebuild implementation so the
Job and online ingestion paths cannot drift in their payload semantics.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys

from dashboard.app import database, rebuild_dependency_path_read_model


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessment-id", required=True)
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stdout,
    )
    logging.info("Starting dependency-path backfill for assessment %s", args.assessment_id)
    with database() as conn:
        result = rebuild_dependency_path_read_model(conn, args.assessment_id)
        if not result.get("graphs"):
            raise RuntimeError(
                "No published normalized dependency graphs found; nothing was rebuilt."
            )
    logging.info("Backfill completed: %s", json.dumps({
        "assessment_id": args.assessment_id,
        "status": "rebuilt",
        **result,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
