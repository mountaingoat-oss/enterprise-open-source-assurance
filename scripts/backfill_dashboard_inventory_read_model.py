"""Bounded PostgreSQL backfill using database-chunked TEXT JSON streaming."""
import argparse
import json
import sys

import ijson
from sqlalchemy import text

ARRAY_SPECS = {
    "canonical_packages": "inventory_document",
    "package_module_associations": "inventory_document",
    "package_observations": "inventory_document",
    "findings": "vulnerability_document",
    "package_query_outcomes": "vulnerability_document",
}
TABLE_FOR = {
    "canonical_packages": "dashboard_inventory_packages",
    "package_module_associations": "dashboard_inventory_associations",
    "package_observations": "dashboard_inventory_observations",
    "findings": "dashboard_inventory_findings",
    "package_query_outcomes": "dashboard_inventory_outcomes",
}
DELETE_TABLES = tuple(TABLE_FOR.values()) + ("dashboard_inventory_meta",)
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


class DatabaseTextReader:
    """File-like reader fetching small TEXT slices; never holds the full document."""
    def __init__(self, conn, assessment_id, column, chunk_size=32768):
        if column not in {"inventory_document", "vulnerability_document"}:
            raise ValueError("Unsupported source column")
        self.conn = conn
        self.assessment_id = assessment_id
        self.column = column
        self.chunk_size = chunk_size
        self.position = 1
        self.eof = False

    def read(self, size=-1):
        if self.eof:
            return ""
        length = self.chunk_size if size is None or size < 0 else min(size, self.chunk_size)
        if length == 0:
            return ""
        query = text(
            "SELECT substring(" + self.column +
            " from :position for :length) FROM assessment_inventory "
            "WHERE assessment_id=:id"
        )
        chunk = self.conn.execute(query, {
            "position": self.position, "length": length, "id": self.assessment_id
        }).scalar_one_or_none()
        if not chunk:
            self.eof = True
            return ""
        self.position += len(chunk)
        return chunk


def _items(conn, assessment_id, column, prefix):
    reader = DatabaseTextReader(conn, assessment_id, column)
    yield from ijson.items(reader, prefix)


def _metadata(conn, assessment_id, column, key, default):
    return next(_items(conn, assessment_id, column, key), default)


def _mapped(field, assessment_id, value):
    item = value
    if isinstance(item, str):
        item = json.loads(item)
    if not isinstance(item, dict) or not item.get("package_id"):
        return None
    common = {
        "assessment_id": assessment_id,
        "package_id": str(item["package_id"]),
        "document": json.dumps(item, separators=(",", ":"), ensure_ascii=False),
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
        common["module_selector"] = str(item.get("module_selector") or item.get("module_path") or "")
    elif field == "findings":
        common["advisory_id"] = str(item.get("advisory_id") or item.get("primary_advisory_id") or "")
    elif field == "package_query_outcomes":
        common["query_status"] = str(item.get("query_status") or "")
    return common


def _stream_array(conn, assessment_id, column, field, batch_size):
    source_records = inserted_records = skipped = 0
    pending = []
    for item in _items(conn, assessment_id, column, field + ".item"):
        source_records += 1
        row = _mapped(field, assessment_id, item)
        if row is None:
            skipped += 1
            continue
        pending.append(row)
        if len(pending) >= batch_size:
            conn.execute(INSERT_SQL[field], pending)
            inserted_records += len(pending)
            pending.clear()
    if pending:
        conn.execute(INSERT_SQL[field], pending)
        inserted_records += len(pending)
    if source_records != inserted_records + skipped:
        raise RuntimeError(field + " stream reconciliation failed")
    return {
        "source_records": source_records,
        "inserted_records": inserted_records,
        "skipped_without_package_id": skipped,
    }


def backfill_one(conn, assessment_id, batch_size):
    exists = conn.execute(text("""
        SELECT 1 FROM assessment_inventory WHERE assessment_id=:id
    """), {"id": assessment_id}).first()
    if exists is None:
        raise ValueError("Assessment " + assessment_id + " was not found")

    # Extract only small metadata values through independent bounded readers.
    generation = _metadata(conn, assessment_id, "inventory_document", "generation", {})
    inventory_summary = _metadata(conn, assessment_id, "inventory_document", "summary", {})
    vulnerability_summary = _metadata(conn, assessment_id, "vulnerability_document", "summary", {})
    semantics = _metadata(conn, assessment_id, "vulnerability_document", "semantics", {})
    unmatched = _metadata(
        conn, assessment_id, "vulnerability_document", "unmatched_observations", []
    )

    for table in DELETE_TABLES:
        conn.execute(text("DELETE FROM " + table + " WHERE assessment_id=:id"), {"id": assessment_id})

    report = {}
    for field, column in ARRAY_SPECS.items():
        report[field] = _stream_array(conn, assessment_id, column, field, batch_size)

    package_total = report["canonical_packages"]["inserted_records"]
    conn.execute(text("""
        INSERT INTO dashboard_inventory_meta
        (assessment_id,generation,inventory_summary,vulnerability_summary,
         semantics,package_total,unmatched_observations)
        VALUES (:id,CAST(:generation AS jsonb),CAST(:inventory_summary AS jsonb),
                CAST(:vulnerability_summary AS jsonb),CAST(:semantics AS jsonb),
                :package_total,CAST(:unmatched AS jsonb))
        ON CONFLICT (assessment_id) DO UPDATE SET
          generation=EXCLUDED.generation,inventory_summary=EXCLUDED.inventory_summary,
          vulnerability_summary=EXCLUDED.vulnerability_summary,semantics=EXCLUDED.semantics,
          package_total=EXCLUDED.package_total,unmatched_observations=EXCLUDED.unmatched_observations
    """), {
        "id": assessment_id,
        "generation": json.dumps(generation or {}),
        "inventory_summary": json.dumps(inventory_summary or {}),
        "vulnerability_summary": json.dumps(vulnerability_summary or {}),
        "semantics": json.dumps(semantics or {}),
        "package_total": package_total,
        "unmatched": json.dumps(unmatched or []),
    })

    verified = {}
    for field, table in TABLE_FOR.items():
        count = conn.execute(text(
            "SELECT count(*) FROM " + table + " WHERE assessment_id=:id"
        ), {"id": assessment_id}).scalar_one()
        expected = report[field]["inserted_records"]
        if count != expected:
            raise RuntimeError(f"{field}: expected {expected} rows, found {count}")
        verified[field] = count
    return {"arrays": report, "verified_rows": verified, "package_total": package_total}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--assessment-id", action="append", dest="assessment_ids")
    group.add_argument("--all", action="store_true")
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--chunk-size", type=int, default=32768)
    args = parser.parse_args()
    if not 1 <= args.batch_size <= 500:
        parser.error("--batch-size must be between 1 and 500")
    if not 4096 <= args.chunk_size <= 65536:
        parser.error("--chunk-size must be between 4096 and 65536")

    from dashboard.app import IS_POSTGRES, database
    if not IS_POSTGRES:
        raise SystemExit("This backfill requires PostgreSQL.")

    with database() as conn:
        ids = ([row[0] for row in conn.execute(text(
            "SELECT assessment_id FROM assessment_inventory ORDER BY assessment_id"
        )).all()] if args.all else args.assessment_ids)

    for assessment_id in ids:
        try:
            with database() as conn:
                report = backfill_one(conn, assessment_id, args.batch_size)
            print(json.dumps({"assessment_id": assessment_id, "status": "verified", **report}), flush=True)
        except Exception as exc:
            print("Backfill failed for " + assessment_id + ": " + str(exc), file=sys.stderr, flush=True)
            raise


if __name__ == "__main__":
    main()
