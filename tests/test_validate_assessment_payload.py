import gzip
import json
import tempfile
import unittest
from pathlib import Path

from scripts.validate_assessment_payload import validate


class AssessmentPayloadValidationTests(unittest.TestCase):
    def test_requires_raw_advisory_and_module_graph_evidence(self):
        payload = {
            "assessment_id": "a1",
            "source_commit": "a" * 40,
            "canonical_inventory_document": {
                "canonical_packages": [{"package_id": "p1"}]
            },
            "vulnerability_assessment_document": {
                "assessment_id": "a1", "source_commit": "a" * 40
            },
            "evidence_document": {
                "sbom": {"components": []},
                "reconciliation": {},
                "normalisation": {},
                "osv_advisory_evidence": {
                    "package_results": [{"package_id": "p1", "advisories": [{"id": "GHSA-1"}]}]
                },
                "maven_module_aware_graph": {"collection_status": "complete", "modules_collected": 1}
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.json.gz"
            with gzip.open(path, "wb") as stream:
                stream.write(json.dumps(payload).encode())
            result = validate(path)
        self.assertEqual(result["canonical_packages"], 1)
        self.assertEqual(result["raw_advisories"], 1)

    def test_rejects_missing_package_query_outcome(self):
        payload = {
            "assessment_id": "a1",
            "source_commit": "a" * 40,
            "canonical_inventory_document": {"canonical_packages": [{"package_id": "p1"}]},
            "vulnerability_assessment_document": {"assessment_id": "a1", "source_commit": "a" * 40},
            "evidence_document": {
                "sbom": {}, "reconciliation": {}, "normalisation": {},
                "osv_advisory_evidence": {"package_results": []},
                "maven_module_aware_graph": {"collection_status": "complete"}
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.json.gz"
            with gzip.open(path, "wb") as stream:
                stream.write(json.dumps(payload).encode())
            with self.assertRaisesRegex(ValueError, "do not cover"):
                validate(path)


if __name__ == "__main__":
    unittest.main()
