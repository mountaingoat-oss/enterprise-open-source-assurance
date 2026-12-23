import unittest

from scripts.backfill_dashboard_inventory_read_model import (
    _iter_array, _mapped, _top_level_value,
)


class BackfillMappingTests(unittest.TestCase):
    def test_canonical_package_fields_are_mapped(self):
        row = _mapped("canonical_packages", "assessment-1", {
            "package_id": "pkg-1",
            "name": "demo",
            "namespace": "org.example",
            "version": "1.2.3",
            "purl": "pkg:maven/org.example/demo@1.2.3",
            "ecosystem": "Maven",
        })
        self.assertEqual(row["assessment_id"], "assessment-1")
        self.assertEqual(row["package_id"], "pkg-1")
        self.assertEqual(row["name"], "demo")
        self.assertEqual(row["namespace"], "org.example")
        self.assertEqual(row["version"], "1.2.3")
        self.assertEqual(row["purl"], "pkg:maven/org.example/demo@1.2.3")
        self.assertEqual(row["ecosystem"], "Maven")

    def test_records_without_package_id_are_countable_skips(self):
        self.assertIsNone(_mapped("package_observations", "assessment-1", {
            "observation_id": "unmatched-1",
            "reason": "no canonical package",
        }))

    def test_finding_uses_primary_advisory_fallback(self):
        row = _mapped("findings", "assessment-1", {
            "package_id": "pkg-1",
            "primary_advisory_id": "GHSA-TEST-0001",
        })
        self.assertEqual(row["advisory_id"], "GHSA-TEST-0001")

    def test_association_module_selector_fallback(self):
        row = _mapped("package_module_associations", "assessment-1", {
            "package_id": "pkg-1",
            "module_path": "services/demo",
        })
        self.assertEqual(row["module_selector"], "services/demo")

    def test_json_string_records_are_supported(self):
        row = _mapped("package_query_outcomes", "assessment-1",
                      '{"package_id":"pkg-1","query_status":"queried"}')
        self.assertEqual(row["query_status"], "queried")

    def test_large_top_level_array_is_iterated_incrementally(self):
        source = '{"package_module_associations":[' + ",".join(
            '{{"package_id":"pkg-{}","module_path":"module-{}"}}'.format(i, i)
            for i in range(2500)
        ) + '],"summary":{"packages":2500}}'
        records = _iter_array(source, "package_module_associations")
        first = next(records)
        self.assertEqual(first["package_id"], "pkg-0")
        self.assertEqual(sum(1 for _ in records), 2499)

    def test_metadata_is_read_without_jsonb_database_cast(self):
        source = '{"generation":{"id":"g1"},"summary":{"packages":2}}'
        self.assertEqual(_top_level_value(source, "generation", {}), {"id": "g1"})
        self.assertEqual(_top_level_value(source, "summary", {}), {"packages": 2})


if __name__ == "__main__":
    unittest.main()
