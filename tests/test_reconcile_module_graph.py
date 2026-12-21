import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from reconcile_module_graph import reconcile


class ReconcileModuleGraphTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "module-a.dot").write_text('"org.example:lib-a:jar:1.2.3:compile";\\n')
        (self.root / "module-b.dot").write_text('"org.example:lib-a:jar:1.2.3:compile";\\n')
        self.inventory = {
            "assessment_id": "test-assessment",
            "source_commit": "abc123",
            "generation": {"source_artifacts": {}},
            "summary": {"module_associations": 0},
            "canonical_packages": [{
                "package_id": "pkg-existing",
                "purl": "pkg:maven/org.example/lib-a@1.2.3",
                "name": "lib-a", "version": "1.2.3", "ecosystem": "maven"
            }],
            "package_observations": [],
            "package_module_associations": []
        }
        self.graph = {
            "source_commit": "abc123",
            "collection_status": "complete",
            "modules_discovered": 2, "modules_collected": 2,
            "nodes": [], "edges": [],
            "module_results": [
                {"module": "org.example:module-a:1", "module_selector": "module-a",
                 "dot_file": "module-a.dot",
                 "nodes": [{"coordinate": "org.example:lib-a:jar:1.2.3:compile",
                            "scope": "compile", "type": "jar"}],
                 "edges": []},
                {"module": "org.example:module-b:1", "module_selector": "module-b",
                 "dot_file": "module-b.dot",
                 "nodes": [{"coordinate": "org.example:lib-a:jar:1.2.3:compile",
                            "scope": "compile", "type": "jar"}],
                 "edges": []}
            ]
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_same_package_associated_with_each_independent_module(self):
        result = reconcile(self.inventory, self.graph, self.root / "dependency-graph.json")
        associations = result["package_module_associations"]
        self.assertEqual({a["module_selector"] for a in associations}, {"module-a", "module-b"})
        self.assertEqual({a["package_id"] for a in associations}, {"pkg-existing"})
        self.assertEqual(result["summary"]["module_aware_matched_nodes"], 2)
        self.assertEqual(result["summary"]["module_aware_unmatched_nodes"], 0)
        self.assertEqual(result["summary"]["module_associations"], 2)

    def test_source_commit_mismatch_is_rejected(self):
        self.graph["source_commit"] = "different"
        with self.assertRaisesRegex(ValueError, "source commit"):
            reconcile(self.inventory, self.graph, self.root / "dependency-graph.json")

    def test_missing_raw_dot_evidence_is_rejected(self):
        self.graph["module_results"][0]["dot_file"] = "missing.dot"
        with self.assertRaisesRegex(ValueError, "Missing raw DOT"):
            reconcile(self.inventory, self.graph, self.root / "dependency-graph.json")


if __name__ == "__main__":
    unittest.main()
