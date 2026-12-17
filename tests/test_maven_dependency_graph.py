import tempfile
import unittest
from pathlib import Path

from scripts.maven_dependency_graph import (
    discover_poms, module_coordinates, parse_coordinate, parse_dot,
)


class MavenDependencyGraphTests(unittest.TestCase):
    def test_discovers_only_declared_reactor_modules_recursively(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pom.xml").write_text(
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                '<artifactId>root</artifactId><modules><module>child</module></modules>'
                '</project>', encoding="utf-8")
            (root / "child").mkdir()
            (root / "child" / "pom.xml").write_text(
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                '<artifactId>child</artifactId></project>', encoding="utf-8")
            (root / "unlisted").mkdir()
            (root / "unlisted" / "pom.xml").write_text("<project/>", encoding="utf-8")
            discovered = discover_poms(root / "pom.xml")
            self.assertEqual(
                [ (root / "pom.xml").resolve(), (root / "child" / "pom.xml").resolve() ],
                discovered,
            )

    def test_module_coordinates_inherits_parent_group_and_version(self):
        with tempfile.TemporaryDirectory() as temp:
            pom = Path(temp) / "pom.xml"
            pom.write_text(
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                '<parent><groupId>org.example</groupId><artifactId>parent</artifactId>'
                '<version>4</version></parent><artifactId>module</artifactId></project>',
                encoding="utf-8")
            self.assertEqual("org.example:module:4", module_coordinates(pom))

    def test_parses_dependency_plugin_dot_edges(self):
        dot = '''digraph "org.example:app:jar:1" {
          "org.example:app:jar:1" -> "org.example:lib:jar:2:compile";
          "org.example:lib:jar:2:compile" -> "org.example:core:jar:3:runtime";
        }'''
        nodes, edges = parse_dot(dot)
        self.assertEqual(3, len(nodes))
        self.assertEqual(2, len(edges))
        self.assertIn(("org.example:app:jar:1",
                       "org.example:lib:jar:2:compile"), edges)

    def test_parses_standard_maven_coordinate(self):
        item = parse_coordinate("org.example:library:jar:2.1.0:compile")
        self.assertEqual("org.example", item["group_id"])
        self.assertEqual("library", item["artifact_id"])
        self.assertEqual("2.1.0", item["version"])
        self.assertEqual("compile", item["scope"])


if __name__ == "__main__":
    unittest.main()
