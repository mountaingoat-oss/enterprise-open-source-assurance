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

    def test_extracts_dependency_management_bom_and_exclusions(self):
        xml = """<project xmlns="http://maven.apache.org/POM/4.0.0">
          <groupId>org.example</groupId><artifactId>service</artifactId>
          <version>1.2.0</version>
          <dependencyManagement><dependencies>
            <dependency><groupId>org.example</groupId><artifactId>platform-bom</artifactId>
              <version>5.0.0</version><type>pom</type><scope>import</scope>
            </dependency>
            <dependency><groupId>org.example</groupId><artifactId>managed-lib</artifactId>
              <version>3.1.0</version><scope>runtime</scope>
            </dependency>
          </dependencies></dependencyManagement>
          <dependencies><dependency>
            <groupId>org.example</groupId><artifactId>client</artifactId>
            <version>2.0.0</version>
            <exclusions><exclusion><groupId>org.bad</groupId>
              <artifactId>legacy</artifactId></exclusion></exclusions>
          </dependency></dependencies>
        </project>"""
        with tempfile.TemporaryDirectory() as tmp:
            pom = Path(tmp) / "effective.xml"
            pom.write_text(xml, encoding="utf-8")
            model = parse_effective_pom(pom)
        self.assertEqual(2, len(model["dependency_management"]))
        bom, managed = model["dependency_management"]
        self.assertTrue(bom["imported_bom"])
        self.assertEqual("org.example:platform-bom:pom:5.0.0", bom["coordinate"])
        self.assertFalse(managed["imported_bom"])
        self.assertEqual("runtime", managed["scope"])
        self.assertEqual([{"group_id": "org.bad", "artifact_id": "legacy"}],
                         model["dependencies"][0]["exclusions"])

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
