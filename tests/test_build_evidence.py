import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts.build_evidence import build, sha256_file


class EvidenceBuilderTests(unittest.TestCase):
    def test_manifest_is_valid_and_hashes_match(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            evidence = root / "evidence"
            evidence.mkdir()
            (evidence / "gitleaks.json").write_text("[]", encoding="utf-8")
            (evidence / "osv.json").write_text('{"results":[]}', encoding="utf-8")
            (evidence / "sbom.cdx.json").write_text('{"components":[]}', encoding="utf-8")
            (evidence / "tool-versions.txt").write_text("test tools", encoding="utf-8")
            (evidence / "source-commit.txt").write_text("a" * 40, encoding="utf-8")

            schema = root / "schema.json"
            schema.write_text(json.dumps({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["schema_version", "assessment_id", "product", "target", "execution", "policy", "evidence"],
                "properties": {
                    "schema_version": {"const": "0.1"},
                    "assessment_id": {"type": "string"},
                    "product": {"type": "object"},
                    "target": {"type": "object"},
                    "execution": {"type": "object"},
                    "policy": {"type": "object"},
                    "evidence": {"type": "array"}
                }
            }), encoding="utf-8")

            args = SimpleNamespace(
                evidence_dir=str(evidence),
                schema=str(schema),
                repository="apache/nifi",
                requested_ref="main",
                commit="a" * 40,
                assessment_id="test-run",
                run_url="https://github.com/example/repo/actions/runs/1",
                policy_version="test-policy"
            )
            manifest, _ = build(args)
            self.assertEqual(len(manifest["evidence"]), 5)
            for item in manifest["evidence"]:
                self.assertEqual(item["sha256"], sha256_file(evidence / item["path"]))
            self.assertTrue((evidence / "assessment-report.md").is_file())
            self.assertTrue((evidence / "manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
