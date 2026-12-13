import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts.build_evidence import build, sha256_file


class EvidenceBuilderTests(unittest.TestCase):
    def test_manifest_validates_against_product_schema_and_hashes_match(self):
        with tempfile.TemporaryDirectory() as temporary:
            evidence = Path(temporary) / "evidence"
            evidence.mkdir()
            samples = {
                "gitleaks.json": "[]",
                "osv.json": '{"results":[]}',
                "sbom.cdx.json": '{"components":[]}',
                "tool-versions.txt": "test tools",
                "source-commit.txt": "a" * 40,
                "started-at.txt": "2026-12-13T10:00:00Z",
                "osv-status.txt": "completed-no-findings"
            }
            for name, content in samples.items():
                (evidence / name).write_text(content, encoding="utf-8")

            args = SimpleNamespace(
                evidence_dir=str(evidence),
                schema="evidence/schemas/manifest.schema.json",
                repository="apache/nifi",
                requested_ref="main",
                commit="a" * 40,
                assessment_id="test-run",
                run_url="https://github.com/example/repo/actions/runs/1",
                policy_version="test-policy"
            )
            manifest, report = build(args)
            self.assertEqual(len(manifest["evidence"]), len(samples))
            for item in manifest["evidence"]:
                self.assertEqual(item["sha256"], sha256_file(evidence / item["path"]))
            self.assertIn("completed-no-findings", report)
            self.assertTrue((evidence / "assessment-report.md").is_file())
            self.assertTrue((evidence / "manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
