import tempfile
import unittest
from pathlib import Path

from scripts.maven_transitive_resolver import (
    aggregate_node_records, command_for_module, missing_poms, module_selector, select_modules,
    normalize_dot_label, parse_dot_normalized,
    without_maven_plugin_dependencies,
)


class ReactorTransitiveResolverTests(unittest.TestCase):
    def test_module_selector_is_relative_to_reactor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pom.xml"
            module = Path(tmp) / "nifi-commons" / "nifi-utils" / "pom.xml"
            self.assertEqual("nifi-commons/nifi-utils", module_selector(root, module))

    def test_explicit_module_selection_matches_artifact_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pom.xml"
            root.write_text("<project><modelVersion>4.0.0</modelVersion><groupId>org.apache.nifi</groupId><artifactId>nifi-root</artifactId><version>2.14.0-SNAPSHOT</version></project>")
            module_a = Path(tmp) / "nifi-commons" / "nifi-expression-language" / "pom.xml"
            module_b = Path(tmp) / "nifi-commons" / "nifi-flow-encryptor" / "pom.xml"
            module_a.parent.mkdir(parents=True)
            module_b.parent.mkdir(parents=True)
            module_a.write_text("<project><modelVersion>4.0.0</modelVersion><groupId>org.apache.nifi</groupId><artifactId>nifi-expression-language</artifactId><version>2.14.0-SNAPSHOT</version></project>")
            module_b.write_text("<project><modelVersion>4.0.0</modelVersion><groupId>org.apache.nifi</groupId><artifactId>nifi-flow-encryptor</artifactId><version>2.14.0-SNAPSHOT</version></project>")
            selected = select_modules([root, module_a, module_b], "nifi-expression-language,nifi-flow-encryptor")
            self.assertEqual([module_a, module_b], selected)

    def test_explicit_module_selection_fails_closed_for_unknown_or_ambiguous(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pom.xml"
            root.write_text("<project><modelVersion>4.0.0</modelVersion><groupId>org.apache.nifi</groupId><artifactId>nifi-root</artifactId><version>2.14.0-SNAPSHOT</version></project>")
            module = Path(tmp) / "module" / "pom.xml"
            module.parent.mkdir()
            module.write_text("<project><modelVersion>4.0.0</modelVersion><groupId>org.apache.nifi</groupId><artifactId>module</artifactId><version>1</version></project>")
            with self.assertRaisesRegex(ValueError, "matched 0 modules"):
                select_modules([root, module], "not-a-real-module")

    def test_aggregation_merges_node_metadata_from_module_results(self):
        module_results = [
            {"module": "module-a", "nodes": [
                {"coordinate": "org.example:lib:jar:1.0:compile",
                 "omitted_occurrences": 1, "annotations": ["omitted for duplicate"]}
            ]},
            {"module": "module-b", "nodes": [
                {"coordinate": "org.example:lib:jar:1.0:compile",
                 "omitted_occurrences": 2, "annotations": ["version managed from 0.9"]},
                {"coordinate": "org.example:other:jar:2.0:test",
                 "omitted_occurrences": 0, "annotations": []}
            ]},
        ]
        nodes, modules = aggregate_node_records(module_results)
        self.assertEqual(3, nodes["org.example:lib:jar:1.0:compile"]["omitted_occurrences"])
        self.assertEqual(
            {"omitted for duplicate", "version managed from 0.9"},
            nodes["org.example:lib:jar:1.0:compile"]["annotations"],
        )
        self.assertEqual({"module-a", "module-b"}, modules["org.example:lib:jar:1.0:compile"])
        self.assertIn("org.example:other:jar:2.0:test", nodes)

    def test_root_module_selector(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pom.xml"
            self.assertEqual(".", module_selector(root, root))

    def test_command_uses_root_reactor_and_selected_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pom.xml"
            command = command_for_module(root, "module", Path(tmp) / "out.dot")
        self.assertIn("-f", command)
        self.assertIn(str(root), command)
        self.assertIn("-pl", command)
        self.assertIn("-am", command)
        self.assertIn("module", command)
        self.assertIn("-DoutputFile=${project.build.directory}/eosa-dependency-tree.dot", command)
        self.assertIn("-DoutputType=dot", command)
        self.assertNotIn("-N", command)
        self.assertNotIn("install", command)

    def test_normalizes_omitted_duplicate_and_mediation_annotations(self):
        label = "(org.junit.jupiter:junit-jupiter-api:jar:6.1.3:test - version managed from 5.13.4; omitted for duplicate)"
        coordinate, omitted, annotations = normalize_dot_label(label)
        self.assertEqual("org.junit.jupiter:junit-jupiter-api:jar:6.1.3:test", coordinate)
        self.assertTrue(omitted)
        self.assertIn("version managed from 5.13.4; omitted for duplicate", annotations[0])

    def test_normalizes_managed_version_without_omitted_marker(self):
        coordinate, omitted, annotations = normalize_dot_label(
            "org.slf4j:slf4j-api:jar:2.0.20:compile (version managed from 1.7.36)"
        )
        self.assertEqual("org.slf4j:slf4j-api:jar:2.0.20:compile", coordinate)
        self.assertFalse(omitted)
        self.assertEqual(["(version managed from 1.7.36)"], annotations)

    def test_preserves_complete_annotation_parentheses(self):
        coordinate, omitted, annotations = normalize_dot_label(
            "org.example:lib:jar:2.0:compile (scope not updated to runtime)"
        )
        self.assertEqual("org.example:lib:jar:2.0:compile", coordinate)
        self.assertFalse(omitted)
        self.assertEqual(["(scope not updated to runtime)"], annotations)

    def test_parses_root_coordinate_without_scope(self):
        dot = '''digraph "org.example:app:jar:1.0" {
          "org.example:app:jar:1.0" -> "org.example:lib:jar:2.0:compile" ;
        }'''
        nodes, edges = parse_dot_normalized(dot)
        self.assertIn("org.example:app:jar:1.0", nodes)
        self.assertIn("org.example:lib:jar:2.0:compile", nodes)
        self.assertEqual(1, len(edges))
        self.assertEqual("org.example:app:jar:1.0", edges[0]["from"])
        self.assertEqual("org.example:lib:jar:2.0:compile", edges[0]["to"])
        self.assertEqual("selected", edges[0]["resolution_status"])

    def test_parses_edges_using_canonical_coordinates(self):
        dot = '''digraph "app" {
          "org.example:app:jar:1:compile" -> "(org.example:lib:jar:2:compile - omitted for duplicate)" ;
          "org.example:app:jar:1:compile" -> "org.example:lib:jar:2:compile (version managed from 1.0)" ;
        }'''
        nodes, edges = parse_dot_normalized(dot)
        self.assertIn("org.example:lib:jar:2:compile", nodes)
        self.assertNotIn("(org.example:lib:jar:2:compile - omitted for duplicate)", nodes)
        self.assertEqual(2, len(edges))
        self.assertEqual(
            {"selected", "omitted"},
            {edge["resolution_status"] for edge in edges},
        )
        self.assertTrue(all(
            edge["from"] == "org.example:app:jar:1:compile"
            and edge["to"] == "org.example:lib:jar:2:compile"
            for edge in edges
        ))
        self.assertEqual(1, nodes["org.example:lib:jar:2:compile"]["omitted_occurrences"])

    def test_identifies_missing_internal_reactor_pom(self):
        log = "[WARNING] The POM for org.apache.nifi:nifi-utils:jar:2.14.0-SNAPSHOT is missing, no dependency information available"
        known = {"org.apache.nifi:nifi-utils:2.14.0-SNAPSHOT":
                 "org.apache.nifi:nifi-utils:2.14.0-SNAPSHOT"}
        found = missing_poms(log, known)
        self.assertEqual(1, len(found))
        self.assertTrue(found[0]["is_internal_reactor_dependency"])
        self.assertEqual("unresolved_missing_pom", found[0]["resolution_status"])

    def test_external_missing_pom_is_not_misclassified_as_internal(self):
        log = "[WARNING] The POM for org.example:external:jar:1.2.3 is missing, no dependency information available"
        self.assertFalse(missing_poms(log, {})[0]["is_internal_reactor_dependency"])


    def test_strips_only_build_plugin_dependencies_and_restores_exact_pom_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            pom = Path(temp) / "pom.xml"
            original = b'''<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies><dependency><artifactId>application-lib</artifactId></dependency></dependencies>
  <build><plugins><plugin><artifactId>custom-plugin</artifactId>
    <dependencies><dependency><artifactId>plugin-only-lib</artifactId></dependency></dependencies>
  </plugin></plugins><pluginManagement><plugins><plugin>
    <artifactId>managed-plugin</artifactId>
    <dependencies><dependency><artifactId>managed-plugin-lib</artifactId></dependency></dependencies>
  </plugin></plugins></pluginManagement></build>
  <profiles><profile><id>extra</id><build><plugins><plugin>
    <artifactId>profile-plugin</artifactId>
    <dependencies><dependency><artifactId>profile-plugin-lib</artifactId></dependency></dependencies>
  </plugin></plugins></build></profile></profiles>
</project>'''
            pom.write_bytes(original)

            with without_maven_plugin_dependencies([pom]) as removed:
                self.assertEqual(3, removed)
                content = pom.read_text(encoding="utf-8")
                self.assertIn("application-lib", content)
                self.assertIn('<project xmlns="http://maven.apache.org/POM/4.0.0"', content)
                self.assertNotIn("<ns0:project", content)
                parsed = __import__("xml.etree.ElementTree", fromlist=["ElementTree"]).fromstring(content)
                self.assertEqual(
                    "{http://maven.apache.org/POM/4.0.0}project", parsed.tag
                )
                self.assertNotIn("plugin-only-lib", content)
                self.assertNotIn("managed-plugin-lib", content)
                self.assertNotIn("profile-plugin-lib", content)

            self.assertEqual(original, pom.read_bytes())

    def test_restores_pom_when_dependency_collection_raises(self):
        with tempfile.TemporaryDirectory() as temp:
            pom = Path(temp) / "pom.xml"
            original = (
                '<project><build><plugins><plugin><dependencies>'
                '<dependency><artifactId>plugin-only</artifactId></dependency>'
                '</dependencies></plugin></plugins></build></project>'
            ).encode()
            pom.write_bytes(original)

            with self.assertRaisesRegex(RuntimeError, "simulated"):
                with without_maven_plugin_dependencies([pom]):
                    raise RuntimeError("simulated Maven failure")

            self.assertEqual(original, pom.read_bytes())


if __name__ == "__main__":
    unittest.main()
