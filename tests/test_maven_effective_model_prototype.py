import tempfile
import unittest
from pathlib import Path

from scripts.maven_effective_model_prototype import parse_effective_pom


class EffectiveModelPrototypeTests(unittest.TestCase):
    def test_extracts_direct_dependencies_and_management(self):
        xml = """<project xmlns="http://maven.apache.org/POM/4.0.0">
          <groupId>org.example</groupId><artifactId>service</artifactId>
          <version>1.2.0</version><packaging>jar</packaging>
          <dependencies>
            <dependency><groupId>org.example</groupId><artifactId>common</artifactId>
              <version>2.0.0</version><scope>runtime</scope><optional>true</optional>
              <exclusions><exclusion><groupId>bad</groupId><artifactId>legacy</artifactId></exclusion></exclusions>
            </dependency>
          </dependencies>
          <dependencyManagement><dependencies>
            <dependency><groupId>org.example</groupId><artifactId>common</artifactId>
              <version>2.0.0</version><scope>runtime</scope></dependency>
            <dependency><groupId>org.example</groupId><artifactId>platform-bom</artifactId>
              <version>4.0.0</version><type>pom</type><scope>import</scope></dependency>
          </dependencies></dependencyManagement>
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
        self.assertEqual([{"group_id": "bad", "artifact_id": "legacy"}], dep["exclusions"])
        self.assertEqual(2, model["dependency_management_count"])
        self.assertEqual(1, len(model["imported_boms"]))
        self.assertEqual(1, len(dep["matching_management"]))

    def test_management_without_version_is_preserved(self):
        xml = """<project xmlns="http://maven.apache.org/POM/4.0.0">
          <groupId>org.example</groupId><artifactId>service</artifactId><version>1</version>
          <dependencyManagement><dependencies><dependency>
            <groupId>org.example</groupId><artifactId>managed</artifactId>
          </dependency></dependencies></dependencyManagement></project>"""
        with tempfile.TemporaryDirectory() as tmp:
            pom = Path(tmp) / "effective.xml"
            pom.write_text(xml, encoding="utf-8")
            model = parse_effective_pom(pom)
        entry = model["dependency_management"][0]
        self.assertEqual("org.example:managed:jar", entry["key"])
        self.assertIsNone(entry["coordinate"])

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
