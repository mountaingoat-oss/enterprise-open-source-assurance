import unittest

from scripts.remediation.dependency_paths import build_dependency_context


class DependencyOccurrenceTests(unittest.TestCase):
    def setUp(self):
        self.package_id = "pkg-amqp"
        self.purl = "pkg:maven/com.rabbitmq/amqp-client@5.35.0"

    def test_selected_and_omitted_occurrences_are_both_preserved(self):
        graph = {
            "nodes": [
                {"node_id": "root-a", "purl": "pkg:maven/org.example/coverage@1", "package_name": "coverage"},
                {"node_id": "parent-a", "purl": "pkg:maven/io.dropwizard/metrics-graphite@4.2.40", "package_name": "metrics-graphite"},
                {"node_id": "target-a", "canonical_package_id": self.package_id, "purl": self.purl, "package_name": "amqp-client"},
                {"node_id": "root-b", "purl": "pkg:maven/org.example/graph@1", "package_name": "graph"},
                {"node_id": "parent-b", "purl": "pkg:maven/io.dropwizard/metrics-graphite@4.2.40", "package_name": "metrics-graphite"},
                {"node_id": "target-b", "canonical_package_id": self.package_id, "purl": self.purl, "package_name": "amqp-client"},
            ],
            "modules": [
                {"module_path": "nifi-code-coverage", "root_node_ids": ["root-a"]},
                {"module_path": "nifi-graph-processors", "root_node_ids": ["root-b"]},
            ],
            "edges": [
                {"edge_id": "a1", "from_node_id": "root-a", "to_node_id": "parent-a", "resolution_status": "selected",
                 "attributes": {"module_selector": "nifi-code-coverage", "occurrence_index": 1}},
                {"edge_id": "a2", "from_node_id": "parent-a", "to_node_id": "target-a", "resolution_status": "omitted",
                 "attributes": {"module_selector": "nifi-code-coverage", "occurrence_index": 3274, "omission_reason": "conflict: 5.38.0"}},
                {"edge_id": "b1", "from_node_id": "root-b", "to_node_id": "parent-b", "resolution_status": "selected",
                 "attributes": {"module_selector": "nifi-graph-processors", "occurrence_index": 2}},
                {"edge_id": "b2", "from_node_id": "parent-b", "to_node_id": "target-b", "resolution_status": "selected",
                 "attributes": {"module_selector": "nifi-graph-processors", "occurrence_index": 260}},
            ],
        }
        associations = [
            {"module_selector": "nifi-code-coverage", "record": {"ecosystem": "maven", "module_selector": "nifi-code-coverage",
             "occurrence_index": 3274, "dependency_path_reference": "nifi-code-coverage#3274",
             "resolution_status": "omitted", "omission_reason": "conflict: 5.38.0"}},
            {"module_selector": "nifi-graph-processors", "record": {"ecosystem": "maven", "module_selector": "nifi-graph-processors",
             "occurrence_index": 260, "dependency_path_reference": "nifi-graph-processors#260",
             "resolution_status": "selected"}},
        ]
        result = build_dependency_context(self.package_id, self.purl, associations,
                                           [("maven", "abc123", graph)], "abc123")
        self.assertTrue(result["path_enumeration"]["complete"])
        self.assertEqual({item["module_path"] for item in result["associated_occurrences"]},
                         {"nifi-code-coverage", "nifi-graph-processors"})
        omitted = next(item for item in result["associated_occurrences"] if item["module_path"] == "nifi-code-coverage")
        self.assertEqual(omitted["resolution_status"], "omitted")
        self.assertEqual(omitted["omission_reason"], "conflict: 5.38.0")
        self.assertEqual([item["module_path"] for item in result["selected_paths"]], ["nifi-graph-processors"])

    def test_omitted_occurrence_is_preserved_when_parent_path_is_missing(self):
        graph = {
            "nodes": [
                {"node_id": "orphan-parent", "package_name": "metrics-graphite"},
                {"node_id": "target", "canonical_package_id": self.package_id,
                 "purl": self.purl, "package_name": "amqp-client"},
            ],
            "modules": [
                {"module_path": "nifi-code-coverage", "root_node_ids": []},
            ],
            "edges": [
                {"edge_id": "omitted-3274", "from_node_id": "orphan-parent",
                 "to_node_id": "target", "resolution_status": "omitted",
                 "attributes": {"module_selector": "nifi-code-coverage",
                                "occurrence_index": 3274,
                                "omission_reason": "dependency mediation conflict"}},
            ],
        }
        associations = [{
            "module_selector": "nifi-code-coverage",
            "record": {"ecosystem": "maven", "module_selector": "nifi-code-coverage",
                       "occurrence_index": 3274, "resolution_status": "omitted",
                       "omission_reason": "dependency mediation conflict"},
        }]
        result = build_dependency_context(self.package_id, self.purl, associations,
                                           [("maven", "abc123", graph)], "abc123")
        self.assertFalse(result["path_enumeration"]["complete"])
        self.assertEqual(result["path_enumeration"]["missing_occurrences"], 1)
        self.assertEqual(len(result["associated_occurrences"]), 1)
        occurrence = result["associated_occurrences"][0]
        self.assertEqual(occurrence["resolution_status"], "omitted")
        self.assertFalse(occurrence["path_complete"])
        self.assertEqual([node["node_id"] for node in occurrence["nodes"]],
                         ["orphan-parent", "target"])

    def test_missing_exact_edge_marks_context_incomplete(self):
        graph = {"nodes": [], "modules": [{"module_path": "module", "root_node_ids": []}], "edges": []}
        associations = [{"module_selector": "module", "record": {"ecosystem": "maven", "occurrence_index": 99}}]
        result = build_dependency_context(self.package_id, self.purl, associations,
                                           [("maven", "abc123", graph)], "abc123")
        self.assertFalse(result["path_enumeration"]["complete"])
        self.assertEqual(result["path_enumeration"]["missing_occurrences"], 1)


if __name__ == "__main__":
    unittest.main()
