import unittest

from scripts.maven_resolver_batch_manifest import partition
from scripts.merge_maven_transitive_graphs import merge_graphs


class ResolverBatchingTests(unittest.TestCase):
    def test_partition_is_balanced_and_lossless(self):
        items = [f"module-{index}" for index in range(37)]
        batches = partition(items, 20)
        self.assertEqual(20, len(batches))
        self.assertEqual(items, [item for batch in batches for item in batch])
        self.assertLessEqual(max(map(len, batches)) - min(map(len, batches)), 1)

    def test_partition_caps_batches_at_module_count(self):
        self.assertEqual([["a"], ["b"]], partition(["a", "b"], 20))

    def test_partition_empty_input(self):
        self.assertEqual([], partition([], 20))

    def test_merge_requires_every_module_exactly_once_and_valid_endpoints(self):
        manifest = {
            "source_commit": "abc123",
            "modules_discovered": 2,
            "modules_selected": 2,
            "batch_count": 2,
            "selected_module_selectors": ["module-a", "module-b"],
            "batches": [
                {"batch_id": "batch-01", "modules": ["module-a"]},
                {"batch_id": "batch-02", "modules": ["module-b"]},
            ],
        }
        graph_a = {
            "selected_module_selectors": ["module-a"],
            "modules_selected": 1,
            "modules_resolved": 1,
            "modules_failed": 0,
            "collection_status": "incomplete",
            "module_results": [{"module": "a", "module_selector": "module-a",
                               "edges": [{"from": "g:a:jar:1", "to": "g:lib:jar:1:compile"}]}],
            "failures": [],
            "nodes": [
                {"raw": "g:a:jar:1", "declared_in_modules": ["a"],
                 "annotations": [], "omitted_occurrences": 0},
                {"raw": "g:lib:jar:1:compile", "declared_in_modules": ["a"],
                 "annotations": [], "omitted_occurrences": 0},
            ],
            "edges": [{"from": "g:a:jar:1", "to": "g:lib:jar:1:compile"}],
            "resolution_completeness": {
                "unresolved_internal_reactor_dependencies": []
            },
        }
        graph_b = {
            "selected_module_selectors": ["module-b"],
            "modules_selected": 1,
            "modules_resolved": 1,
            "modules_failed": 0,
            "collection_status": "incomplete",
            "module_results": [{"module": "b", "module_selector": "module-b",
                               "edges": [{"from": "g:b:jar:1", "to": "g:lib:jar:1:compile"}]}],
            "failures": [],
            "nodes": [
                {"raw": "g:b:jar:1", "declared_in_modules": ["b"],
                 "annotations": [], "omitted_occurrences": 0},
                {"raw": "g:lib:jar:1:compile", "declared_in_modules": ["b"],
                 "annotations": [], "omitted_occurrences": 1},
            ],
            "edges": [{"from": "g:b:jar:1", "to": "g:lib:jar:1:compile"}],
            "resolution_completeness": {
                "unresolved_internal_reactor_dependencies": []
            },
        }
        merged = merge_graphs(manifest, [
            ("batch-01", graph_a), ("batch-02", graph_b)
        ])
        self.assertEqual("complete", merged["collection_status"])
        self.assertEqual(2, merged["modules_resolved"])
        self.assertEqual(3, merged["summary"]["unique_nodes"])
        self.assertEqual(2, merged["summary"]["unique_edges"])
        self.assertEqual("partial", merged["batch_summary"][0]["shard_status"])
        edge_a = next(edge for edge in merged["edges"] if edge["from"] == "g:a:jar:1")
        self.assertEqual(["a"], edge_a["modules"])
        self.assertEqual(["module-a"], edge_a["module_selectors"])
        self.assertTrue(all(edge["modules"] for edge in merged["edges"]))
        shared = next(node for node in merged["nodes"]
                      if node["raw"] == "g:lib:jar:1:compile")
        self.assertEqual(["a", "b"], shared["declared_in_modules"])
        self.assertEqual(1, shared["omitted_occurrences"])

    def test_merge_marks_missing_batch_modules_incomplete(self):
        manifest = {
            "source_commit": "abc123",
            "modules_discovered": 1,
            "modules_selected": 1,
            "batch_count": 1,
            "selected_module_selectors": ["module-a"],
            "batches": [{"batch_id": "batch-01", "modules": ["module-a"]}],
        }
        merged = merge_graphs(manifest, [])
        self.assertEqual("incomplete", merged["collection_status"])
        self.assertEqual(1, merged["modules_failed"])
        self.assertTrue(merged["integrity_errors"])


if __name__ == "__main__":
    unittest.main()
