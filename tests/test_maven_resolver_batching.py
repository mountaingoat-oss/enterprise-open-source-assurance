import subprocess
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
from pathlib import Path

from scripts.maven_transitive_resolver import (
    parse_dot_normalized,
    selected_dependency_edges,
    without_maven_telemetry_extensions,
    is_transient_maven_failure,
    resolve_module,
)
from scripts.maven_resolver_batch_manifest import partition
from scripts.merge_maven_transitive_graphs import merge_graphs


class ResolverBatchingTests(unittest.TestCase):

    def test_transient_maven_failures_are_classified_narrowly(self):
        self.assertTrue(is_transient_maven_failure(
            "Could not transfer artifact; status code: 429, Too Many Requests"
        ))
        self.assertTrue(is_transient_maven_failure(
            "HTTP response code: 503 Service Unavailable"
        ))
        self.assertFalse(is_transient_maven_failure(
            "Could not find artifact org.example:missing:jar:1.0 in central"
        ))
        self.assertFalse(is_transient_maven_failure(
            "Non-resolvable parent POM: malformed model"
        ))

    def test_resolver_retries_http_429_then_succeeds(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module_dir = root / "module-a"
            module_dir.mkdir()
            root_pom = root / "pom.xml"
            module_pom = module_dir / "pom.xml"
            root_pom.write_text("<project/>", encoding="utf-8")
            module_pom.write_text(
                "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                "<groupId>org.example</groupId><artifactId>module-a</artifactId>"
                "<version>1.0</version></project>",
                encoding="utf-8",
            )
            output_dir = root / "output"
            output_dir.mkdir()
            dot = module_dir / "target" / "eosa-dependency-tree.dot"
            dot.parent.mkdir()
            dot.write_text(
                'digraph "org.example:module-a:jar:1.0" {\n'
                '"org.example:module-a:jar:1.0";\n}\n',
                encoding="utf-8",
            )
            failures = subprocess.CompletedProcess(
                args=[], returncode=1,
                stdout="Could not transfer artifact; status code: 429 Too Many Requests",
            )
            success = subprocess.CompletedProcess(args=[], returncode=0, stdout="BUILD SUCCESS")
            with patch("scripts.maven_transitive_resolver.subprocess.run",
                       side_effect=[failures, success]) as run, \
                 patch("scripts.maven_transitive_resolver.time.sleep") as sleep:
                result = resolve_module(root_pom, module_pom, output_dir, "mvn", 60, {})
            self.assertEqual(2, run.call_count)
            self.assertIn("-U", run.call_args_list[1].args[0])
            sleep.assert_called_once_with(10)
            self.assertEqual("org.example:module-a:1.0", result["module"])

    def test_resolver_does_not_retry_permanent_maven_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module_dir = root / "module-a"
            module_dir.mkdir()
            root_pom = root / "pom.xml"
            module_pom = module_dir / "pom.xml"
            root_pom.write_text("<project/>", encoding="utf-8")
            module_pom.write_text(
                "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                "<groupId>org.example</groupId><artifactId>module-a</artifactId>"
                "<version>1.0</version></project>",
                encoding="utf-8",
            )
            failed = subprocess.CompletedProcess(
                args=[], returncode=1,
                stdout="Could not find artifact org.example:missing:jar:1.0 in central",
            )
            with patch("scripts.maven_transitive_resolver.subprocess.run",
                       return_value=failed) as run, \
                 patch("scripts.maven_transitive_resolver.time.sleep") as sleep:
                with self.assertRaisesRegex(RuntimeError, "attempts=1"):
                    resolve_module(root_pom, module_pom, root / "output", "mvn", 60, {})
            run.assert_called_once()
            sleep.assert_not_called()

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
        self.assertEqual(
            [{"module": "a", "module_selector": "module-a", "occurrence_index": 0}],
            edge_a["provenance"],
        )
        self.assertTrue(all(edge["provenance"] for edge in merged["edges"]))
        shared = next(node for node in merged["nodes"]
                      if node["raw"] == "g:lib:jar:1:compile")
        self.assertEqual(["a", "b"], shared["declared_in_modules"])
        self.assertEqual(1, shared["omitted_occurrences"])


    def test_dot_parser_preserves_selected_and_omitted_edge_occurrences(self):
        dot = """digraph "g:root:jar:1" {
"g:root:jar:1" -> "g:lib:jar:2:compile";
"g:root:jar:1" -> "g:lib:jar:1:compile (omitted for conflict with 2)";
"g:parent:jar:1:compile" -> "(g:lib:jar:2:compile - omitted for duplicate)";
}"""
        nodes, edges = parse_dot_normalized(dot)
        self.assertEqual(3, len(edges))
        selected = [edge for edge in edges if edge["resolution_status"] == "selected"]
        omitted = [edge for edge in edges if edge["resolution_status"] == "omitted"]
        self.assertEqual(1, len(selected))
        self.assertEqual(2, len(omitted))
        self.assertEqual("conflict: 2", omitted[0]["omission_reason"])
        self.assertEqual("duplicate", omitted[1]["omission_reason"])
        graph = {"edges": edges}
        self.assertEqual(selected, selected_dependency_edges(graph))

    def test_same_coordinate_pair_keeps_both_resolution_statuses(self):
        dot = """digraph "g:root:jar:1" {
"g:root:jar:1" -> "g:lib:jar:2:compile";
"g:root:jar:1" -> "g:lib:jar:2:compile (omitted for duplicate)";
}"""
        _, edges = parse_dot_normalized(dot)
        self.assertEqual(2, len(edges))
        self.assertEqual(
            {"selected", "omitted"},
            {edge["resolution_status"] for edge in edges},
        )


    def test_merge_keeps_selected_and_omitted_occurrences_for_same_edge(self):
        manifest = {
            "source_commit": "abc123",
            "modules_discovered": 1,
            "modules_selected": 1,
            "batch_count": 1,
            "selected_module_selectors": ["module-a"],
            "batches": [{"batch_id": "batch-01", "modules": ["module-a"]}],
        }
        root, dependency = "g:root:jar:1", "g:lib:jar:2:compile"
        occurrences = [
            {"from": root, "to": dependency, "resolution_status": "selected",
             "omission_reason": None, "annotations": [], "occurrence_index": 0},
            {"from": root, "to": dependency, "resolution_status": "omitted",
             "omission_reason": "duplicate", "annotations": ["omitted for duplicate"],
             "occurrence_index": 1},
        ]
        shard = {
            "selected_module_selectors": ["module-a"],
            "modules_selected": 1, "modules_resolved": 1, "modules_failed": 0,
            "collection_status": "complete", "failures": [],
            "module_results": [{
                "module": "a", "module_selector": "module-a", "edges": occurrences,
            }],
            "nodes": [
                {"raw": root, "declared_in_modules": ["a"], "annotations": [],
                 "omitted_occurrences": 0},
                {"raw": dependency, "declared_in_modules": ["a"], "annotations": [],
                 "omitted_occurrences": 1},
            ],
            "resolution_completeness": {
                "unresolved_internal_reactor_dependencies": [],
            },
        }
        merged = merge_graphs(manifest, [("batch-01", shard)])
        self.assertEqual("complete", merged["collection_status"])
        self.assertEqual(2, len(merged["edges"]))
        self.assertEqual(
            {"selected", "omitted"},
            {edge["resolution_status"] for edge in merged["edges"]},
        )
        self.assertTrue(all(len(edge["provenance"]) == 1 for edge in merged["edges"]))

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


    def test_gradle_telemetry_core_extensions_are_temporarily_removed_and_restored(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            extensions_dir = root / ".mvn"
            extensions_dir.mkdir()
            extensions_file = extensions_dir / "extensions.xml"
            original = b"""<?xml version="1.0" encoding="UTF-8"?>
<extensions xmlns="http://maven.apache.org/EXTENSIONS/1.0.0">
  <extension><groupId>com.gradle</groupId><artifactId>develocity-maven-extension</artifactId><version>2.6.0</version></extension>
  <extension><groupId>com.gradle</groupId><artifactId>common-custom-user-data-maven-extension</artifactId><version>2.4.0</version></extension>
  <extension><groupId>org.example</groupId><artifactId>required-extension</artifactId><version>1.0</version></extension>
</extensions>
"""
            extensions_file.write_bytes(original)
            with without_maven_telemetry_extensions(root / "pom.xml") as removed:
                self.assertEqual(2, removed)
                active = ET.parse(extensions_file).getroot()
                artifacts = [
                    next(child.text for child in list(extension)
                         if child.tag.rsplit("}", 1)[-1] == "artifactId")
                    for extension in list(active)
                ]
                self.assertEqual(["required-extension"], artifacts)
                self.assertTrue(extensions_file.read_bytes() != original)
            self.assertEqual(original, extensions_file.read_bytes())

    def test_gradle_telemetry_extensions_are_restored_when_resolution_raises(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            extensions_dir = root / ".mvn"
            extensions_dir.mkdir()
            extensions_file = extensions_dir / "extensions.xml"
            original = b"""<extensions xmlns="http://maven.apache.org/EXTENSIONS/1.0.0">
  <extension><groupId>com.gradle</groupId><artifactId>develocity-maven-extension</artifactId><version>2.6.0</version></extension>
</extensions>
"""
            extensions_file.write_bytes(original)
            with self.assertRaisesRegex(RuntimeError, "simulated Maven failure"):
                with without_maven_telemetry_extensions(root / "pom.xml") as removed:
                    self.assertEqual(1, removed)
                    raise RuntimeError("simulated Maven failure")
            self.assertEqual(original, extensions_file.read_bytes())

    def test_unrelated_maven_core_extensions_are_left_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            extensions_dir = root / ".mvn"
            extensions_dir.mkdir()
            extensions_file = extensions_dir / "extensions.xml"
            original = b"""<extensions>
  <extension><groupId>org.example</groupId><artifactId>custom-extension</artifactId><version>1</version></extension>
</extensions>
"""
            extensions_file.write_bytes(original)
            with without_maven_telemetry_extensions(root / "pom.xml") as removed:
                self.assertEqual(0, removed)
                self.assertEqual(original, extensions_file.read_bytes())
            self.assertEqual(original, extensions_file.read_bytes())



if __name__ == "__main__":
    unittest.main()
