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
    def log_progress(event: dict) -> None:
        event_type = event.get("event")
        if event_type == "start":
            logging.info(
                "Backfill initialized: assessment=%s packages=%s associations=%s "
                "graphs=%s graph_nodes=%s graph_edges=%s",
                event["assessment_id"], event["packages_total"], event["associations"],
                event["graphs"], event["graph_nodes"], event["graph_edges"],
            )
        elif event_type == "package_started":
            logging.info(
                "Starting package %s/%s: package_id=%s",
                event["package_number"], event["packages_total"], event["package_id"],
            )
        elif event_type == "progress":
            logging.info(
                "Backfill progress: %s/%s packages (%.1f%%), %.2f packages/sec, "
                "elapsed=%.1fs, occurrences=%s, descendants=%s",
                event["packages_processed"], event["packages_total"],
                100 * event["packages_processed"] / max(event["packages_total"], 1),
                event["packages_per_second"], event["elapsed_seconds"],
                event["occurrences"], event["descendants"],
            )
        elif event_type == "slow_package":
            logging.warning(
                "Slow package: %s/%s package_id=%s elapsed=%.3fs "
                "(enumeration=%.3fs descendants=%.3fs persistence=%.3fs)",
                event["package_number"], event["packages_total"], event["package_id"],
                event["elapsed_seconds"], event["enumeration_seconds"],
                event["descendant_seconds"], event["persistence_seconds"],
            )
        elif event_type == "complete":
            logging.info("Backfill computation complete: %s", json.dumps(
                {key: value for key, value in event.items() if key != "event"},
                sort_keys=True,
            ))

    logging.info("Starting dependency-path backfill for assessment %s", args.assessment_id)
    from sqlalchemy import text
    with database() as conn:
        conn.execute(text("UPDATE dependency_path_builds SET status = :status, updated_at = CURRENT_TIMESTAMP WHERE assessment_id = :id"), {"status": "running", "id": args.assessment_id})
    with database() as conn:
        result = rebuild_dependency_path_read_model(
            conn, args.assessment_id, progress_callback=log_progress
        )
        if not result.get("graphs"):
            raise RuntimeError(
                "No published normalized dependency graphs found; nothing was rebuilt."
            )
    with database() as conn:
        expected = conn.execute(text("SELECT COUNT(*) FROM dashboard_inventory_packages WHERE assessment_id = :id"), {"id": args.assessment_id}).scalar_one()
        actual = conn.execute(text("SELECT COUNT(*) FROM dependency_path_read_model WHERE assessment_id = :id AND graph_generation = :generation"), {"id": args.assessment_id, "generation": result["generation"]}).scalar_one()
        if actual != expected or expected == 0:
            raise RuntimeError(f"Read-model coverage mismatch: {actual}/{expected} packages")
        conn.execute(text("UPDATE dependency_path_builds SET status = :status, progress = CAST(:progress AS jsonb), result = CAST(:result AS jsonb), error = NULL, updated_at = CURRENT_TIMESTAMP WHERE assessment_id = :id"), {"status": "ready", "progress": json.dumps({"packages_processed": actual, "packages_total": expected}), "result": json.dumps(result), "id": args.assessment_id})
    logging.info("Backfill transaction committed: %s", json.dumps({
        "assessment_id": args.assessment_id,
        "status": "rebuilt",
        **result,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
