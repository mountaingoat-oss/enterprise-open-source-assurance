"""Backfill the PostgreSQL dashboard inventory read model one assessment at a time.

Run as a one-off job with the EOSA application database environment configured:
    python -m scripts.backfill_dashboard_inventory_read_model --all
"""
import argparse
import json
import sys

from sqlalchemy import text

from dashboard.app import IS_POSTGRES, database, refresh_dashboard_inventory_read_model


ARRAY_FIELDS = (
    "canonical_packages",
    "package_module_associations",
    "package_observations",
    "findings",
    "package_query_outcomes",
    "unmatched_observations",
)


def _fragments(document, field):
    values = document.get(field) or []
    if not isinstance(values, list):
        raise ValueError(f"{field} must be a JSON array")
    result = []
    for index, value in enumerate(values):
        if not isinstance(value, dict):
            raise ValueError(f"{field}[{index}] must be an object")
        result.append(json.dumps(value, separators=(",", ":"), ensure_ascii=False))
    return result


def backfill_one(conn, assessment_id):
    row = conn.execute(text("""
        SELECT source_commit,product,inventory_document,vulnerability_document
        FROM assessment_inventory WHERE assessment_id=:id
    """), {"id": assessment_id}).first()
    if row is None:
        raise ValueError(f"Assessment {assessment_id} not found")
    inventory = json.loads(row[2])
    vulnerabilities = json.loads(row[3])
    array_fields = {field: _fragments(
        inventory if field in {"canonical_packages", "package_module_associations",
                               "package_observations"} else vulnerabilities, field
    ) for field in ARRAY_FIELDS}
    refresh_dashboard_inventory_read_model(
        conn, assessment_id, array_fields, inventory, vulnerabilities
    )
    expected = {
        "packages": len(array_fields["canonical_packages"]),
        "associations": len(array_fields["package_module_associations"]),
        "observations": len(array_fields["package_observations"]),
        "findings": len(array_fields["findings"]),
        "outcomes": len(array_fields["package_query_outcomes"]),
    }
    actual = {}
    for key, table in (
        ("packages", "dashboard_inventory_packages"),
        ("associations", "dashboard_inventory_associations"),
        ("observations", "dashboard_inventory_observations"),
        ("findings", "dashboard_inventory_findings"),
        ("outcomes", "dashboard_inventory_outcomes"),
    ):
        actual[key] = conn.execute(text(
            "SELECT count(*) FROM " + table + " WHERE assessment_id=:id"
        ), {"id": assessment_id}).scalar_one()
    if actual != expected:
        raise RuntimeError(
            f"Assessment {assessment_id} count mismatch: expected={expected}, actual={actual}"
        )
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessment-id", action="append", dest="assessment_ids")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    if not IS_POSTGRES:
        raise SystemExit("This backfill requires PostgreSQL.")
    if bool(args.all) == bool(args.assessment_ids):
        parser.error("Specify exactly one of --all or --assessment-id")
    with database() as conn:
        if args.all:
            ids = [row[0] for row in conn.execute(text(
                "SELECT assessment_id FROM assessment_inventory ORDER BY assessment_id"
            )).all()]
        else:
            ids = args.assessment_ids
    for assessment_id in ids:
        # Each assessment is its own transaction. A failure rolls back only that
        # assessment; rerunning is safe because the read-model refresh is idempotent.
        try:
            with database() as conn:
                counts = backfill_one(conn, assessment_id)
            print(json.dumps({"assessment_id": assessment_id, "status": "verified",
                              "counts": counts}, sort_keys=True), flush=True)
        except Exception as exc:
            print(f"Backfill failed for {assessment_id}: {exc}", file=sys.stderr, flush=True)
            raise


if __name__ == "__main__":
    main()
