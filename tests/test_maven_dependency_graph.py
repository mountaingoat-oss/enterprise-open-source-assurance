import shutil
import tempfile
import unittest
from unittest.mock import patch, Mock
from pathlib import Path

from scripts.maven_dependency_graph import (
    build_graph, discover_poms, module_coordinates, parse_coordinate, parse_dot,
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


    def test_build_graph_streams_and_writes_incremental_progress(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pom.xml").write_text(
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                '<groupId>org.example</groupId><artifactId>root</artifactId>'
                '<version>1</version><modules><module>child</module></modules>'
                '</project>', encoding="utf-8")
            (root / "child").mkdir()
            (root / "child" / "pom.xml").write_text(
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                '<parent><groupId>org.example</groupId><artifactId>root</artifactId>'
                '<version>1</version></parent><artifactId>child</artifactId></project>',
                encoding="utf-8")
            output = Path("relative-out") / root.name
            resolved_output = Path.cwd() / output

            commands = []

            def fake_maven(command, cwd, timeout, check):
                commands.append(command)
                output_file = next(arg.split("=", 1)[1] for arg in command
                                   if arg.startswith("-DoutputFile="))
                output_path = Path(output_file)
                # Maven resolves relative -DoutputFile values against cwd,
                # not the Python process working directory.
                if not output_path.is_absolute():
                    output_path = Path(cwd) / output_path
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(
                    'digraph "org.example:demo:jar:1" {\\n'
                    ' "org.example:demo:jar:1" -> "org.example:lib:jar:2:compile";\\n'
                    '}\\n', encoding="utf-8")
                return Mock(returncode=0)

            with patch("scripts.maven_dependency_graph.subprocess.run",
                       side_effect=fake_maven):
                graph = build_graph(root / "pom.xml", output, timeout=10)

            self.assertEqual("complete", graph["collection_status"])
            self.assertTrue(all("-N" in command for command in commands))
            self.assertEqual(2, graph["modules_collected"])
            self.assertTrue((resolved_output / "collection-progress.json").is_file())
            self.assertTrue(all((resolved_output / item["dot_file"]).is_file()
                                for item in graph["module_results"]))
            shutil.rmtree(resolved_output)
            self.assertEqual(2, len(graph["module_results"]))
            self.assertTrue(all("elapsed_seconds" in item
                                for item in graph["module_results"]))


if __name__ == "__main__":
    unittest.main()
