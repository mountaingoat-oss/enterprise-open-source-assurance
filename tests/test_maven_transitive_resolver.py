import tempfile
import unittest
from pathlib import Path

from scripts.maven_transitive_resolver import command_for_module, module_selector
from scripts.maven_dependency_graph import parse_dot


class ReactorTransitiveResolverTests(unittest.TestCase):
    def test_module_selector_is_relative_to_reactor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pom.xml"
            module = Path(tmp) / "nifi-commons" / "nifi-utils" / "pom.xml"
            self.assertEqual(
                "nifi-commons/nifi-utils",
                module_selector(root, module),
            )

    def test_root_module_selector(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pom.xml"
            self.assertEqual(".", module_selector(root, root))

    def test_command_uses_root_reactor_and_selected_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pom.xml"
            module = Path(tmp) / "module" / "pom.xml"
            command = command_for_module(root, "module", Path(tmp) / "out.dot")
        self.assertIn("-f", command)
        self.assertIn(str(root), command)
        self.assertIn("-pl", command)
        self.assertIn("module", command)
        self.assertIn("-DoutputType=dot", command)
        self.assertNotIn("-N", command)
        self.assertNotIn("install", command)

    def test_parses_transitive_dot_edges(self):
        dot = '''digraph "org.example:app:jar:1" {
          "org.example:app:jar:1:compile" -> "org.example:direct:jar:2:compile";
          "org.example:direct:jar:2:compile" -> "org.example:transitive:jar:3:runtime";
        }'''
        nodes, edges = parse_dot(dot)
        self.assertEqual(3, len(nodes))
        self.assertEqual(2, len(edges))
        self.assertIn(
            ("org.example:direct:jar:2:compile",
             "org.example:transitive:jar:3:runtime"),
            edges,
        )


if __name__ == "__main__":
    unittest.main()
