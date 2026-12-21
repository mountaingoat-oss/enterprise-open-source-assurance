import unittest

from scripts.ingest_assessment_chunks import MAX_CHUNK_BYTES, build_chunks, encode


class AssessmentChunkBuilderTests(unittest.TestCase):
    def fixture(self, count=45):
        packages = [{"package_id": f"p{i}", "purl": f"pkg:maven/x{i}@1"} for i in range(count)]
        inventory = {
            "assessment_id": "run-1", "source_commit": "a" * 40, "schema_version": "1.0",
            "summary": {"packages": count}, "generation": {"source": "test"},
            "canonical_packages": packages,
            "package_observations": [{"package_id": f"p{i}", "source": "syft"} for i in range(count)],
            "package_module_associations": [{"package_id": f"p{i}", "module_selector": "module"} for i in range(count)],
        }
        assessment = {
            "assessment_id": "run-1", "source_commit": "a" * 40,
            "summary": {"queried": count},
            "findings": [{"package_id": f"p{i}", "advisory_id": f"GHSA-{i}"} for i in range(count)],
            "package_query_outcomes": [{"package_id": f"p{i}", "status": "queried"} for i in range(count)],
            "unmatched_observations": [{"reason": "unmatched"} for _ in range(3)],
        }
        return inventory, assessment

    def test_preserves_all_records_across_chunks(self):
        inventory, assessment = self.fixture()
        metadata, chunks = build_chunks(inventory, assessment)
        self.assertEqual(metadata["inventory_metadata"]["schema_version"], "1.0")
        for key, source in (
            ("canonical_packages", inventory["canonical_packages"]),
            ("package_observations", inventory["package_observations"]),
            ("package_module_associations", inventory["package_module_associations"]),
            ("findings", assessment["findings"]),
            ("package_query_outcomes", assessment["package_query_outcomes"]),
            ("unmatched_observations", assessment["unmatched_observations"]),
        ):
            combined = [item for chunk in chunks for item in chunk[key]]
            self.assertEqual(combined, source, key)

    def test_chunks_by_actual_bytes_not_package_count(self):
        inventory, assessment = self.fixture(count=2)
        assessment["findings"] = [
            {"package_id": "p0", "advisory_id": f"ADV-{i}", "evidence": "x" * 900}
            for i in range(12)
        ]
        metadata, chunks = build_chunks(inventory, assessment, max_bytes=2500)
        self.assertGreater(len(chunks), 1)
        for index, records in enumerate(chunks):
            envelope = {
                "assessment_id": "run-1", "source_commit": "a" * 40,
                "product": "X" * 200, "chunk_index": index,
                "total_chunks": len(chunks), "metadata": metadata, "records": records,
            }
            self.assertLessEqual(len(encode(envelope)), 2500)
        combined_findings = [item for chunk in chunks for item in chunk["findings"]]
        self.assertEqual(combined_findings, assessment["findings"])

    def test_incremental_accounting_handles_utf8_and_array_commas(self):
        inventory, assessment = self.fixture(count=3)
        inventory["generation"] = {"source": "测试", "description": "é" * 40}
        assessment["findings"] = [
            {"package_id": "p0", "details": "漏洞-" + str(i) + ("λ" * 80)}
            for i in range(8)
        ]
        metadata, chunks = build_chunks(inventory, assessment, max_bytes=1800)
        self.assertGreater(len(chunks), 1)
        for index, records in enumerate(chunks):
            envelope = {
                "assessment_id": "run-1", "source_commit": "a" * 40,
                "product": "X" * 200, "chunk_index": index,
                "total_chunks": len(chunks), "metadata": metadata, "records": records,
            }
            self.assertLessEqual(len(encode(envelope)), 1800)
        combined = [item for chunk in chunks for item in chunk["findings"]]
        self.assertEqual(combined, assessment["findings"])

    def test_rejects_missing_or_duplicate_package_outcomes(self):
        inventory, assessment = self.fixture(count=1)
        assessment["package_query_outcomes"] = []
        with self.assertRaises(ValueError):
            build_chunks(inventory, assessment)

    def test_rejects_single_record_larger_than_byte_budget(self):
        inventory, assessment = self.fixture(count=1)
        assessment["findings"] = [{"package_id": "p0", "evidence": "x" * 5000}]
        with self.assertRaisesRegex(ValueError, "single findings record"):
            build_chunks(inventory, assessment, max_bytes=1000)


if __name__ == "__main__":
    unittest.main()
