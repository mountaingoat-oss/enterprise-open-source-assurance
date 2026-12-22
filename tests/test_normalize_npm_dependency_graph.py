import json
import tempfile
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator

from scripts.normalize_npm_dependency_graph import normalize_npm_lock


class NpmNormalizedGraphTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "packages" / "web").mkdir(parents=True)
        (self.root / "package.json").write_text(json.dumps({"name": "demo", "version": "1.0.0", "workspaces": ["packages/*"]}), encoding="utf-8")
        (self.root / "packages" / "web" / "package.json").write_text(
            json.dumps({"name": "@demo/web", "version": "1.0.0"}), encoding="utf-8")
        self.commit = "a" * 40
        self.assessment_id = "npm-run-1"
        self.lock = {
            "name": "demo", "version": "1.0.0", "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0",
                     "dependencies": {"left-pad": "^1.3.0"},
                     "devDependencies": {"jest": "^29.0.0"}},
                "node_modules/left-pad": {"version": "1.3.0", "integrity": "sha512-test"},
                "node_modules/jest": {"version": "29.0.0", "dev": True},
                "packages/web": {"name": "@demo/web", "version": "1.0.0",
                                 "dependencies": {"left-pad": "^1.3.0"}},
            },
        }
        self.inventory = {
            "assessment_id": self.assessment_id, "source_commit": self.commit,
            "canonical_packages": [
                {"package_id": "pkg-left", "purl": "pkg:npm/left-pad@1.3.0"},
                {"package_id": "pkg-jest", "purl": "pkg:npm/jest@29.0.0"},
            ],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def normalize(self):
        return normalize_npm_lock(self.lock, self.inventory, self.root,
                                  self.assessment_id, "org/repo", self.commit, "Demo")

    def test_resolves_lockfile_and_workspace_relationships(self):
        graph = self.normalize()
        self.assertEqual("npm", graph["ecosystem"])
        self.assertEqual(2, len(graph["modules"]))
        self.assertEqual({"pkg-left", "pkg-jest"},
                         {n["canonical_package_id"] for n in graph["nodes"] if n["canonical_package_id"]})
        self.assertIn("development", {e["scope"] for e in graph["edges"]})
        self.assertTrue(any(e["attributes"]["module_selector"] == "packages/web" for e in graph["edges"]))

    def test_output_matches_shared_normalized_schema(self):
        graph = self.normalize()
        schema = json.loads(Path("evidence/schemas/dependency-graph.schema.json").read_text())
        errors = list(Draft202012Validator(schema).iter_errors(graph))
        self.assertEqual([], [e.message for e in errors])

    def test_project_path_namespaces_multiple_independent_npm_projects(self):
        first = self.normalize()
        second = normalize_npm_lock(self.lock, self.inventory, self.root,
                                    self.assessment_id, "org/repo", self.commit, "Demo",
                                    "nifi-registry/web-ui")
        self.assertNotEqual(first["nodes"][0]["node_id"], second["nodes"][0]["node_id"])
        self.assertTrue(all(m["module_path"].startswith("nifi-registry/web-ui") for m in second["modules"]))
        self.assertTrue(all(e["attributes"]["module_selector"].startswith("nifi-registry/web-ui")
                            for e in second["edges"]))
    def test_rejects_unsupported_lockfile_version(self):
        self.lock["lockfileVersion"] = 1
        with self.assertRaisesRegex(ValueError, "lockfileVersion 2 and 3"):
            self.normalize()

    def test_rejects_inventory_commit_mismatch(self):
        self.inventory["source_commit"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.normalize()


if __name__ == "__main__":
    unittest.main()
