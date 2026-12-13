import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts.package_reconciliation import reconcile, render_markdown
from scripts.build_evidence import (
    build, count_osv_ecosystems, count_osv_packages,
    count_sbom_ecosystems, parse_tool_versions, sha256_file
)


class EvidenceBuilderTests(unittest.TestCase):
    def test_manifest_uses_installed_tool_versions_and_hashes_match(self):
        with tempfile.TemporaryDirectory() as temporary:
            evidence = Path(temporary) / "evidence"
            evidence.mkdir()
            samples = {
                "gitleaks.json": "[]",
                "osv.json": '{"results":[]}',
                "osv-sbom.json": '{"results":[]}',
                "sbom.cdx.json": '{"components":[]}',
                "tool-versions.txt": (
                    "Gitleaks=8.30.1\nOSV-Scanner=2.7.1\nSyft=1.57.2\n"
                    "Python=3.12.0\n"
                ),
                "source-commit.txt": "a" * 40,
                "started-at.txt": "2026-12-13T10:00:00Z",
                "osv-status.txt": "completed-no-findings",
                "osv-sbom-status.txt": "completed-no-findings"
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
            tool_versions = {item["name"]: item["version"] for item in manifest["tools"]}
            self.assertEqual(tool_versions["Gitleaks"], "8.30.1")
            self.assertEqual(tool_versions["OSV-Scanner"], "2.7.1")
            self.assertEqual(tool_versions["Syft"], "1.57.2")
            self.assertIn("1.57.2", report)
            evidence_paths = {item["path"] for item in manifest["evidence"]}
            generated_evidence = {
                "package-reconciliation.json",
                "package-reconciliation.md",
                "vulnerability-findings.json",
                "vulnerability-report.md",
                "finding-triage.json", "finding-triage.md"
            }
            self.assertEqual(evidence_paths, set(samples) | generated_evidence)
            self.assertEqual(len(manifest["evidence"]), len(samples) + 6)
            for item in manifest["evidence"]:
                self.assertEqual(item["sha256"], sha256_file(evidence / item["path"]))
            self.assertTrue((evidence / "finding-triage.json").is_file())
            triage = json.loads((evidence / "finding-triage.json").read_text(encoding="utf-8"))
            self.assertEqual(triage["summary"]["needs_review"], 0)
            self.assertTrue((evidence / "finding-triage.md").is_file())
            self.assertIn("Initial findings awaiting review: 0", report)
            self.assertTrue((evidence / "assessment-report.md").is_file())
            self.assertTrue((evidence / "manifest.json").is_file())

    def test_package_inventory_counts_and_normalizes_ecosystems(self):
        sbom = {
            "components": [
                {"purl": "pkg:maven/org.example/library@1.0"},
                {"purl": "pkg:npm/example@2.0"},
                {"purl": "pkg:pypi/example@3.0"}
            ]
        }
        osv = {
            "results": [
                {"packages": [
                    {"package": {"ecosystem": "Maven"}},
                    {"package": {"ecosystem": "npm"}},
                    {"package": {"ecosystem": "PyPI"}}
                ]}
            ]
        }
        self.assertEqual(count_sbom_ecosystems(sbom), {
            "maven": 1, "npm": 1, "pypi": 1
        })
        self.assertEqual(count_osv_ecosystems(osv), {
            "maven": 1, "npm": 1, "pypi": 1
        })
        self.assertEqual(count_osv_packages(osv), 3)

    def test_package_reconciliation_tracks_unique_purls_and_source_paths(self):
        sbom = {
            "components": [
                {"purl": "pkg:maven/org.example/a@1.0", "name": "a", "version": "1.0"},
                {"purl": "pkg:maven/org.example/b@2.0", "name": "b", "version": "2.0"}
            ]
        }
        source = {
            "results": [
                {"source": {"path": "/runner/target/module-a/pom.xml", "type": "lockfile"},
                 "packages": [
                     {"package": {"purl": "pkg:maven/org.example/a@1.0",
                                  "name": "org.example:a", "version": "1.0"}},
                     {"package": {"purl": "pkg:maven/org.example/a@1.0",
                                  "name": "org.example:a", "version": "1.0"}}
                 ]},
                {"source": {"path": "/runner/target/module-b/pom.xml", "type": "lockfile"},
                 "packages": [
                     {"package": {"purl": "pkg:maven/org.example/c@3.0",
                                  "name": "org.example:c", "version": "3.0"}}
                 ]}
            ]
        }
        sbom_osv = {
            "results": [{
                "source": {"path": "/runner/evidence-output/sbom.cdx.json", "type": "sbom"},
                "packages": [
                    {"package": {"purl": "pkg:maven/org.example/a@1.0",
                                 "name": "a", "version": "1.0"}}
                ]
            }]
        }
        result = reconcile(sbom, source, sbom_osv)
        summary = result["summary"]
        self.assertEqual(summary["syft_unique_purls"], 2)
        self.assertEqual(summary["osv_source_records"], 3)
        self.assertEqual(summary["osv_source_unique_purls"], 2)
        self.assertEqual(summary["osv_source_duplicate_records"], 1)
        self.assertEqual(summary["syft_and_osv_source"], 1)
        self.assertEqual(summary["syft_only_vs_osv_source"], 1)
        self.assertEqual(summary["osv_source_only_vs_syft"], 1)
        self.assertEqual(summary["syft_and_osv_sbom"], 1)
        self.assertEqual(
            result["osv_source_only_vs_syft"][0]["source_files"],
            ["target/module-b/pom.xml"]
        )
        self.assertIn("Exact PURL differences", render_markdown(result))

    def test_missing_version_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "versions.txt"
            path.write_text("Gitleaks=8.30.1\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_tool_versions(path)


if __name__ == "__main__":
    unittest.main()
