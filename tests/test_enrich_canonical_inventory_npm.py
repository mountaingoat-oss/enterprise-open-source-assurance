import unittest

from scripts.enrich_canonical_inventory_npm import enrich_inventory


class NpmCanonicalAttributionTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {
            "assessment_id": "assessment-1", "source_commit": "a" * 40,
            "canonical_packages": [
                {"package_id": "pkg-a", "purl": "pkg:npm/a@1.0.0"},
                {"package_id": "pkg-b", "purl": "pkg:npm/b@2.0.0"},
            ],
            "package_module_associations": [],
            "summary": {"module_associations": 0},
            "generation": {"source_artifacts": {}},
        }
        self.graph = {
            "assessment_id": "assessment-1", "source_commit": "a" * 40,
            "ecosystem": "npm", "collection_status": "complete", "schema_version": "1.0",
            "modules": [{
                "module_id": "module-ui", "module_name": "ui", "module_version": "1.0.0",
                "module_path": "web/ui", "root_node_ids": ["root"],
            }],
            "nodes": [
                {"node_id": "root", "purl": None, "canonical_package_id": None},
                {"node_id": "a", "purl": "pkg:npm/a@1.0.0", "canonical_package_id": "pkg-a"},
                {"node_id": "b", "purl": "pkg:npm/b@2.0.0", "canonical_package_id": "pkg-b"},
            ],
            "edges": [
                {"edge_id": "edge-a", "from_node_id": "root", "to_node_id": "a",
                 "scope": "production", "resolution_status": "selected"},
                {"edge_id": "edge-b", "from_node_id": "a", "to_node_id": "b",
                 "scope": "production", "resolution_status": "selected"},
            ],
        }

    def test_adds_direct_and_transitive_module_associations(self):
        result = enrich_inventory(self.inventory, self.graph)
        by_package = {x["package_id"]: x for x in result["package_module_associations"]}
        self.assertEqual(by_package["pkg-a"]["dependency_depth"], 1)
        self.assertEqual(by_package["pkg-b"]["dependency_depth"], 2)
        self.assertEqual(by_package["pkg-a"]["module_selector"], "web/ui")
        self.assertEqual(result["summary"]["npm_module_associations"], 2)

    def test_is_idempotent(self):
        first = enrich_inventory(self.inventory, self.graph)
        second = enrich_inventory(first, self.graph)
        self.assertEqual(len(second["package_module_associations"]), 2)

    def test_rejects_incomplete_graph(self):
        graph = dict(self.graph, collection_status="partial")
        with self.assertRaisesRegex(ValueError, "incomplete npm graph"):
            enrich_inventory(self.inventory, graph)

    def test_rejects_cross_assessment_graph(self):
        graph = dict(self.graph, assessment_id="other")
        with self.assertRaisesRegex(ValueError, "disagree on assessment_id"):
            enrich_inventory(self.inventory, graph)


if __name__ == "__main__":
    unittest.main()
