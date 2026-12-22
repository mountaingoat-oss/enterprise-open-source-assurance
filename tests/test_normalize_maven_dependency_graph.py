import json
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator

from scripts.normalize_maven_dependency_graph import normalize_graph


class NormalizedMavenGraphTests(unittest.TestCase):
    def setUp(self):
        self.commit = "a" * 40
        self.assessment_id = "123456"
        self.graph = {
            "schema_version": "1.4-reactor-transitive-batched-occurrences",
            "generated_at": "2026-12-22T10:00:00+00:00",
            "source_commit": self.commit,
            "modules_discovered": 1,
            "modules_resolved": 1,
            "modules_failed": 0,
            "collection_status": "complete",
            "resolution_completeness": {
                "unresolved_internal_reactor_dependency_count": 0
            },
            "nodes": [
                {"raw": "org.example:app:jar:1.0", "group_id": "org.example",
                 "artifact_id": "app", "type": "jar", "version": "1.0",
                 "declared_in_modules": ["."]},
                {"raw": "org.example:lib:jar:2.0:compile", "group_id": "org.example",
                 "artifact_id": "lib", "type": "jar", "version": "2.0",
                 "scope": "compile", "declared_in_modules": ["."]},
            ],
            "module_results": [{
                "module": "org.example:app:1.0",
                "module_selector": ".",
                "nodes": [
                    {"coordinate": "org.example:app:jar:1.0"},
                    {"coordinate": "org.example:lib:jar:2.0:compile"},
                ],
                "edges": [
                    {"from": "org.example:app:jar:1.0",
                     "to": "org.example:lib:jar:2.0:compile",
                     "resolution_status": "selected", "occurrence_index": 0},
                    {"from": "org.example:app:jar:1.0",
                     "to": "org.example:lib:jar:2.0:compile",
                     "resolution_status": "omitted", "omission_reason": "conflict",
                     "occurrence_index": 1},
                ],
            }],
        }
        self.inventory = {
            "assessment_id": self.assessment_id,
            "source_commit": self.commit,
            "canonical_packages": [{
                "package_id": "pkg-canonical-lib",
                "purl": "pkg:maven/org.example/lib@2.0",
            }],
        }

    def normalize(self):
        return normalize_graph(
            self.graph, self.inventory, self.assessment_id,
            "mountaingoat-oss/nifi", self.commit, "nifi",
        )

    def test_output_conforms_to_normalized_graph_json_schema(self):
        result = self.normalize()
        schema = json.loads(Path("evidence/schemas/dependency-graph.schema.json").read_text())
        errors = list(Draft202012Validator(schema).iter_errors(result))
        self.assertEqual([], [error.message for error in errors])

    def test_maps_module_root_and_canonical_package_identity(self):
        result = self.normalize()
        self.assertEqual("maven", result["ecosystem"])
        self.assertEqual(".", result["modules"][0]["module_path"])
        self.assertEqual(1, len(result["modules"][0]["root_node_ids"]))
        lib = next(node for node in result["nodes"] if node["package_name"] == "lib")
        self.assertEqual("pkg-canonical-lib", lib["canonical_package_id"])
        self.assertEqual("pkg:maven/org.example/lib@2.0", lib["purl"])

    def test_preserves_selected_and_omitted_occurrences_and_scope(self):
        result = self.normalize()
        self.assertEqual(2, len(result["edges"]))
        self.assertEqual({"selected", "omitted"},
                         {edge["resolution_status"] for edge in result["edges"]})
        self.assertEqual({"production"}, {edge["scope"] for edge in result["edges"]})

    def test_unmatched_exact_purl_is_not_fuzzy_linked(self):
        self.inventory["canonical_packages"] = []
        result = self.normalize()
        lib = next(node for node in result["nodes"] if node["package_name"] == "lib")
        self.assertIsNone(lib["canonical_package_id"])
        self.assertEqual("unmatched", lib["attributes"]["canonical_reconciliation"])

    def test_rejects_incomplete_graph(self):
        self.graph["collection_status"] = "incomplete"
        with self.assertRaisesRegex(ValueError, "incomplete Maven graph"):
            self.normalize()

    def test_rejects_source_commit_mismatch(self):
        with self.assertRaisesRegex(ValueError, "source commit"):
            normalize_graph(
                self.graph, self.inventory, self.assessment_id,
                "mountaingoat-oss/nifi", "b" * 40, "nifi",
            )

    def test_rejects_inventory_assessment_mismatch(self):
        self.inventory["assessment_id"] = "different"
        with self.assertRaisesRegex(ValueError, "assessment_id"):
            self.normalize()


if __name__ == "__main__":
    unittest.main()
