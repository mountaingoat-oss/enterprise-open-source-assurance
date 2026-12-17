import tempfile
import unittest
from pathlib import Path

from scripts.maven_effective_model_prototype import parse_effective_pom


class EffectiveModelPrototypeTests(unittest.TestCase):
    def test_extracts_interpolated_direct_dependencies_from_effective_pom(self):
        xml = """<project xmlns="http://maven.apache.org/POM/4.0.0">
          <groupId>org.example</groupId><artifactId>service</artifactId>
          <version>1.2.0</version><packaging>jar</packaging>
          <dependencies>
            <dependency><groupId>org.example</groupId><artifactId>common</artifactId>
              <version>2.0.0</version><scope>runtime</scope><optional>true</optional>
            </dependency>
          </dependencies>
        </project>"""
        with tempfile.TemporaryDirectory() as tmp:
            pom = Path(tmp) / "effective.xml"
            pom.write_text(xml, encoding="utf-8")
            model = parse_effective_pom(pom)
        self.assertEqual("org.example:service:jar:1.2.0", model["project"])
        self.assertEqual(1, len(model["dependencies"]))
        dep = model["dependencies"][0]
        self.assertEqual("org.example:common:jar:2.0.0", dep["coordinate"])
        self.assertEqual("runtime", dep["scope"])
        self.assertTrue(dep["optional"])

    def test_rejects_unresolved_coordinates(self):
        xml = """<project xmlns="http://maven.apache.org/POM/4.0.0">
          <groupId>org.example</groupId><artifactId>service</artifactId>
          <version>1</version><dependencies><dependency>
          <groupId>org.example</groupId><artifactId>common</artifactId>
          <version>${missing.version}</version></dependency></dependencies></project>"""
        with tempfile.TemporaryDirectory() as tmp:
            pom = Path(tmp) / "effective.xml"
            pom.write_text(xml, encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_effective_pom(pom)


if __name__ == "__main__":
    unittest.main()
