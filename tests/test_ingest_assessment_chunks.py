import unittest

from scripts.ingest_assessment_chunks import build_chunks


class AssessmentChunkBuilderTests(unittest.TestCase):
    def test_preserves_all_package_related_records(self):
        packages = [{"package_id": f"p{i}", "purl": f"pkg:maven/x{i}@1"} for i in range(45)]
        inventory = {
            "assessment_id": "run-1", "source_commit": "a" * 40, "schema_version": "1.0",
            "summary": {"packages": 45}, "generation": {"source": "test"},
            "canonical_packages": packages,
            "package_observations": [{"package_id": f"p{i}", "source": "syft"} for i in range(45)],
            "package_module_associations": [{"package_id": f"p{i}", "module_selector": "module"} for i in range(45)],
        }
        assessment = {
            "assessment_id": "run-1", "source_commit": "a" * 40,
            "summary": {"queried": 45},
            "findings": [{"package_id": f"p{i}", "advisory_id": f"GHSA-{i}"} for i in range(45)],
            "package_query_outcomes": [{"package_id": f"p{i}", "status": "queried"} for i in range(45)],
            "unmatched_observations": [{"reason": "unmatched"} for _ in range(3)],
        }
        metadata, chunks = build_chunks(inventory, assessment)
        self.assertEqual(metadata["inventory_metadata"]["schema_version"], "1.0")
        self.assertEqual(sum(len(c["canonical_packages"]) for c in chunks), 45)
        self.assertEqual(sum(len(c["package_observations"]) for c in chunks), 45)
        self.assertEqual(sum(len(c["package_module_associations"]) for c in chunks), 45)
        self.assertEqual(sum(len(c["findings"]) for c in chunks), 45)
        self.assertEqual(sum(len(c["package_query_outcomes"]) for c in chunks), 45)
        self.assertEqual(sum(len(c["unmatched_observations"]) for c in chunks), 3)

    def test_rejects_missing_or_duplicate_package_outcomes(self):
        inventory = {"canonical_packages": [{"package_id": "p1"}]}
        assessment = {"package_query_outcomes": []}
        with self.assertRaises(ValueError):
            build_chunks(inventory, assessment)


if __name__ == "__main__":
    unittest.main()
