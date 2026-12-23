import unittest

from scripts.backfill_dashboard_inventory_read_model import (
    _mapped, _stream_array,
)


class StreamArrayTests(unittest.TestCase):
    def test_streams_jsonb_rows_in_bounded_batches_without_substring(self):
        class FakeResult:
            def __init__(self):
                self.rows = [
                    ({"package_id": "p1", "name": "one"},),
                    ({"package_id": "p2", "name": "two"},),
                    ({"package_id": "p3", "name": "three"},),
                ]
                self.closed = False

            def fetchmany(self, size):
                batch, self.rows = self.rows[:size], self.rows[size:]
                return batch

            def close(self):
                self.closed = True

        class FakeConnection:
            def __init__(self):
                self.result = FakeResult()
                self.query = None
                self.options = {}

            def execution_options(self, **kwargs):
                self.options.update(kwargs)
                return self

            def execute(self, statement, parameters=None):
                self.query = str(statement)
                return self.result

        class FakeWriter:
            def __init__(self):
                self.inserted = []

            def execute(self, statement, parameters=None):
                self.inserted.extend(parameters)

        reader = FakeConnection()
        writer = FakeWriter()
        report = _stream_array(reader, writer, "assessment-1", "canonical_packages", 2)

        self.assertIn("jsonb_array_elements", reader.query)
        self.assertNotIn("substring(", reader.query.lower())
        self.assertEqual(reader.options["stream_results"], True)
        self.assertEqual(len(writer.inserted), 3)
        self.assertEqual(report["source_records"], 3)
        self.assertEqual(report["inserted_records"], 3)
        self.assertTrue(reader.result.closed)

    def test_stream_rejects_unknown_array(self):
        with self.assertRaises(ValueError):
            _stream_array(None, None, "assessment-1", "unknown", 10)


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
