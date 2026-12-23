import io
import unittest

import ijson

from scripts.backfill_dashboard_inventory_read_model import (
    DatabaseTextReader, _mapped,
)


class ChunkedReaderTests(unittest.TestCase):
    def test_reader_returns_bounded_chunks_and_stops_at_eof(self):
        class FakeConnection:
            def __init__(self):
                self.source = '{"items":[1,2,3]}'
                self.calls = []

            def execute(self, query, params):
                self.calls.append(params)
                start = params["position"] - 1
                value = self.source[start:start + params["length"]]
                return FakeResult(value)

        class FakeResult:
            def __init__(self, value):
                self.value = value

            def scalar_one_or_none(self):
                return self.value

        conn = FakeConnection()
        reader = DatabaseTextReader(conn, "assessment-1", "inventory_document", chunk_size=5)
        parsed = list(ijson.items(reader, "items.item"))
        self.assertEqual(parsed, [1, 2, 3])
        self.assertTrue(all(call["length"] <= 5 for call in conn.calls))
        self.assertGreater(len(conn.calls), 1)

    def test_reader_rejects_unapproved_column(self):
        with self.assertRaises(ValueError):
            DatabaseTextReader(None, "assessment-1", "other_column")

    def test_reader_eof_is_sticky(self):
        class EmptyConnection:
            def execute(self, query, params):
                return type("Result", (), {"scalar_one_or_none": lambda self: ""})()
        reader = DatabaseTextReader(EmptyConnection(), "a", "inventory_document")
        self.assertEqual(reader.read(10), "")
        self.assertEqual(reader.read(10), "")


class BackfillMappingTests(unittest.TestCase):
    def test_canonical_package_fields_are_mapped(self):
        row = _mapped("canonical_packages", "assessment-1", {
            "package_id": "pkg-1", "name": "demo", "namespace": "org.example",
            "version": "1.2.3", "purl": "pkg:maven/org.example/demo@1.2.3",
            "ecosystem": "Maven",
        })
        self.assertEqual(row["package_id"], "pkg-1")
        self.assertEqual(row["name"], "demo")

    def test_records_without_package_id_are_skipped(self):
        self.assertIsNone(_mapped("package_observations", "assessment-1", {
            "observation_id": "unmatched",
        }))

    def test_finding_advisory_fallback(self):
        row = _mapped("findings", "assessment-1", {
            "package_id": "pkg-1", "primary_advisory_id": "GHSA-TEST-0001",
        })
        self.assertEqual(row["advisory_id"], "GHSA-TEST-0001")


if __name__ == "__main__":
    unittest.main()
