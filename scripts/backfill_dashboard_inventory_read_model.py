"""Bounded PostgreSQL backfill for the dashboard inventory read model.

The source columns are TEXT containing JSON. Do not cast these multi-megabyte
documents to JSONB inside PostgreSQL: that forces PostgreSQL to parse and
materialize the full document and can exhaust the database container.

Instead, fetch the TEXT documents once and parse top-level arrays incrementally
in the backfill process with ijson. Only a bounded batch of mapped records is
held before insertion. The source documents remain authoritative.
"""
import argparse
import io
import json
import sys

import ijson
from sqlalchemy import text


ARRAY_SPECS = {
    "canonical_packages": "inventory",
    "package_module_associations": "inventory",
    "package_observations": "inventory",
    "findings": "vulnerability",
    "package_query_outcomes": "vulnerability",
}

DELETE_TABLES = (
    "dashboard_inventory_packages",
    "dashboard_inventory_associations",
    "dashboard_inventory_observations",
    "dashboard_inventory_findings",
    "dashboard_inventory_outcomes",
    "dashboard_inventory_meta",
)

INSERT_SQL = {
    "canonical_packages": text("""
        INSERT INTO dashboard_inventory_packages
        (assessment_id,package_id,package_name,package_namespace,package_version,
         package_purl,package_ecosystem,package_document)
        VALUES (:assessment_id,:package_id,:name,:namespace,:version,:purl,:ecosystem,
                CAST(:document AS jsonb))
        ON CONFLICT (assessment_id,package_id) DO UPDATE SET
          package_name=EXCLUDED.package_name,package_namespace=EXCLUDED.package_namespace,
          package_version=EXCLUDED.package_version,package_purl=EXCLUDED.package_purl,
          package_ecosystem=EXCLUDED.package_ecosystem,package_document=EXCLUDED.package_document
    """),
    "package_module_associations": text("""
        INSERT INTO dashboard_inventory_associations
        (assessment_id,package_id,module_selector,record_document)
        VALUES (:assessment_id,:package_id,:module_selector,CAST(:document AS jsonb))
    """),
    "package_observations": text("""
        INSERT INTO dashboard_inventory_observations
        (assessment_id,package_id,record_document)
        VALUES (:assessment_id,:package_id,CAST(:document AS jsonb))
    """),
    "findings": text("""
        INSERT INTO dashboard_inventory_findings
        (assessment_id,package_id,advisory_id,record_document)
        VALUES (:assessment_id,:package_id,:advisory_id,CAST(:document AS jsonb))
    """),
    "package_query_outcomes": text("""
        INSERT INTO dashboard_inventory_outcomes
        (assessment_id,package_id,query_status,record_document)
        VALUES (:assessment_id,:package_id,:query_status,CAST(:document AS jsonb))
        ON CONFLICT (assessment_id,package_id) DO UPDATE SET
          query_status=EXCLUDED.query_status,record_document=EXCLUDED.record_document
    """),
}

TABLE_FOR = {
    "canonical_packages": "dashboard_inventory_packages",
    "package_module_associations": "dashboard_inventory_associations",
    "package_observations": "dashboard_inventory_observations",
    "findings": "dashboard_inventory_findings",
    "package_query_outcomes": "dashboard_inventory_outcomes",
}


def _document(value):
    if isinstance(value, str):
        return json.loads(value)
    return value


def _top_level_value(document, key, default):
    values = ijson.items(io.StringIO(document), key)
    return next(values, default)


def _iter_array(document, field):
    """Yield one top-level array item at a time; never build the array in memory."""
    yield from ijson.items(io.StringIO(document), field + ".item")


def _mapped(field, assessment_id, value):
    item = _document(value)
    if not isinstance(item, dict) or not item.get("package_id"):
        return None
    encoded = json.dumps(item, separators=(",", ":"), ensure_ascii=False)
    common = {
        "assessment_id": assessment_id,
        "package_id": str(item["package_id"]),
        "document": encoded,
    }
    if field == "canonical_packages":
        common.update({
            "name": str(item.get("name") or ""),
            "namespace": str(item.get("namespace") or ""),
            "version": str(item.get("version") or ""),
            "purl": str(item.get("purl") or ""),
            "ecosystem": str(item.get("ecosystem") or ""),
        })
    elif field == "package_module_associations":
        common["module_selector"] = str(
            item.get("module_selector") or item.get("module_path") or ""
        )
    elif field == "findings":
        common["advisory_id"] = str(
            item.get("advisory_id") or item.get("primary_advisory_id") or ""
        )
    elif field == "package_query_outcomes":
        common["query_status"] = str(item.get("query_status") or "")
    return common


def _stream_array(conn, assessment_id, document, field, batch_size):
    source_records = 0
    inserted_records = 0
    skipped_without_package_id = 0
    pending = []

    for item in _iter_array(document, field):
        source_records += 1
        mapped = _mapped(field, assessment_id, item)
        if mapped is None:
            skipped_without_package_id += 1
            continue
        pending.append(mapped)
        if len(pending) >= batch_size:
            conn.execute(INSERT_SQL[field], pending)
            inserted_records += len(pending)
            pending.clear()

    if pending:
        conn.execute(INSERT_SQL[field], pending)
        inserted_records += len(pending)

    if source_records != inserted_records + skipped_without_package_id:
        raise RuntimeError(
            f"{field}: streamed={source_records}, inserted={inserted_records}, "
            f"skipped={skipped_without_package_id}"
        )
    return {
        "source_records": source_records,
        "inserted_records": inserted_records,
        "skipped_without_package_id": skipped_without_package_id,
    }


def backfill_one(conn, assessment_id, batch_size):
    # The source columns are TEXT, not JSONB. Fetch their bytes once and parse
    # incrementally in this bounded Job rather than invoking PostgreSQL JSONB
    # conversion or jsonb_array_elements on the large source documents.
    source = conn.execute(text("""
        SELECT inventory_document, vulnerability_document
        FROM assessment_inventory
        WHERE assessment_id=:id
    """), {"id": assessment_id}).first()
    if source is None:
        raise ValueError("Assessment " + assessment_id + " was not found")

    inventory_document, vulnerability_document = source
    if not isinstance(inventory_document, str) or not isinstance(vulnerability_document, str):
        raise TypeError("Assessment source documents must be TEXT JSON")

    inventory_summary = _top_level_value(inventory_document, "summary", {})
    generation = _top_level_value(inventory_document, "generation", {})
    vulnerability_summary = _top_level_value(vulnerability_document, "summary", {})
    semantics = _top_level_value(vulnerability_document, "semantics", {})
    unmatched = _top_level_value(
        vulnerability_document, "unmatched_observations", []
    )

    # Rebuild only this assessment. The caller commits only after every stream
    # and reconciliation check succeeds.
    for table in DELETE_TABLES:
        conn.execute(
            text("DELETE FROM " + table + " WHERE assessment_id=:id"),
            {"id": assessment_id},
        )

    documents = {
        "inventory": inventory_document,
        "vulnerability": vulnerability_document,
    }
    report = {}
    for field, source_name in ARRAY_SPECS.items():
        report[field] = _stream_array(
            conn, assessment_id, documents[source_name], field, batch_size
        )

    package_total = report["canonical_packages"]["inserted_records"]
    conn.execute(text("""
        INSERT INTO dashboard_inventory_meta
        (assessment_id,generation,inventory_summary,vulnerability_summary,
         semantics,package_total,unmatched_observations)
        VALUES (:id,CAST(:generation AS jsonb),CAST(:inventory_summary AS jsonb),
                CAST(:vulnerability_summary AS jsonb),CAST(:semantics AS jsonb),
                :package_total,CAST(:unmatched AS jsonb))
        ON CONFLICT (assessment_id) DO UPDATE SET
          generation=EXCLUDED.generation,
          inventory_summary=EXCLUDED.inventory_summary,
          vulnerability_summary=EXCLUDED.vulnerability_summary,
          semantics=EXCLUDED.semantics,
          package_total=EXCLUDED.package_total,
          unmatched_observations=EXCLUDED.unmatched_observations
    """), {
        "id": assessment_id,
        "generation": json.dumps(generation or {}),
        "inventory_summary": json.dumps(inventory_summary or {}),
        "vulnerability_summary": json.dumps(vulnerability_summary or {}),
        "semantics": json.dumps(semantics or {}),
        "package_total": package_total,
        "unmatched": json.dumps(unmatched or []),
    })

    actual = {}
    for field, table in TABLE_FOR.items():
        actual[field] = conn.execute(text(
            "SELECT count(*) FROM " + table + " WHERE assessment_id=:id"
        ), {"id": assessment_id}).scalar_one()
        expected = report[field]["inserted_records"]
        if actual[field] != expected:
            raise RuntimeError(
                f"{field} row-count mismatch: streamed_inserted={expected}, "
                f"read_model={actual[field]}"
            )

    if actual["canonical_packages"] != package_total:
        raise RuntimeError(
            f"package_total mismatch: metadata={package_total}, "
            f"read_model={actual['canonical_packages']}"
        )
    return {"arrays": report, "verified_rows": actual, "package_total": package_total}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--assessment-id", action="append", dest="assessment_ids")
    group.add_argument("--all", action="store_true")
    parser.add_argument("--batch-size", type=int, default=500)
    args = parser.parse_args()
    if not 1 <= args.batch_size <= 2000:
        parser.error("--batch-size must be between 1 and 2000")

    from dashboard.app import IS_POSTGRES, database

    if not IS_POSTGRES:
        raise SystemExit("This backfill requires PostgreSQL.")

    with database() as conn:
        if args.all:
            assessment_ids = [
                row[0] for row in conn.execute(text(
                    "SELECT assessment_id FROM assessment_inventory ORDER BY assessment_id"
                )).all()
            ]
        else:
            assessment_ids = args.assessment_ids

    for assessment_id in assessment_ids:
        try:
            with database() as conn:
                report = backfill_one(conn, assessment_id, args.batch_size)
            print(json.dumps({
                "assessment_id": assessment_id,
                "status": "verified",
                **report,
            }, sort_keys=True), flush=True)
        except Exception as exc:
            print(
                "Backfill failed for " + assessment_id + ": " + str(exc),
                file=sys.stderr,
                flush=True,
            )
            raise


if __name__ == "__main__":
    main()
