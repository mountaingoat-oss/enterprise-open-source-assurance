import tempfile
import unittest
from pathlib import Path

from scripts.discover_ecosystem_projects import discover


class RepositoryDiscoveryTests(unittest.TestCase):
    def test_discovers_nested_ecosystems_and_skips_generated_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixtures = {
                "nifi-frontend/src/main/frontend/package.json": "{}",
                "nifi-frontend/src/main/frontend/package-lock.json": "{}",
                "nifi-registry/web/package.json": "{}",
                "nifi-registry/web/yarn.lock": "",
                "service/pyproject.toml": "",
                "service/poetry.lock": "",
                "agent/go.mod": "module example",
                "agent/go.sum": "",
                "cli/Cargo.toml": "",
                "cli/Cargo.lock": "",
                "java/pom.xml": "<project/>",
                "vendor/ignored/package-lock.json": "{}",
                "web/node_modules/dep/package-lock.json": "{}",
                "generated/target/pom.xml": "<project/>",
            }
            for name, content in fixtures.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            result = discover(root)
            projects = {(item["ecosystem"], item["project_root"]) for item in result["projects"]}
            self.assertIn(("npm", "nifi-frontend/src/main/frontend"), projects)
            self.assertIn(("yarn", "nifi-registry/web"), projects)
            self.assertIn(("python", "service"), projects)
            self.assertIn(("go", "agent"), projects)
            self.assertIn(("rust", "cli"), projects)
            self.assertIn(("maven", "java"), projects)
            self.assertFalse(any("vendor" in root for _, root in projects))
            self.assertFalse(any("node_modules" in root for _, root in projects))
            self.assertEqual("entire_repository", result["discovery_scope"])

    def test_records_manifest_without_lockfile(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "frontend").mkdir()
            (root / "frontend" / "package.json").write_text("{}")
            result = discover(root)
            project = next(p for p in result["projects"] if p["ecosystem"] == "npm")
            self.assertEqual("manifest_without_lockfile", project["discovery_status"])
            self.assertEqual([], project["lockfile_paths"])


if __name__ == "__main__":
    unittest.main()
