import subprocess
import tempfile
import unittest
from pathlib import Path


class MavenInstallerWorkflowTests(unittest.TestCase):
    def test_installer_uses_bounded_retry_and_pinned_version(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/maven-reactor-transitive-resolver.yml").read_text()
        self.assertIn('MAVEN_VERSION="3.10.2"', workflow)
        self.assertIn('for attempt in 1 2 3 4', workflow)
        self.assertIn('Retrying Maven installation', workflow)
        self.assertIn('tar -tzf "$MAVEN_ARCHIVE"', workflow)
        self.assertIn('grep -F "Apache Maven $MAVEN_VERSION"', workflow)

    def test_embedded_installer_shell_is_valid(self):
        import re
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/maven-reactor-transitive-resolver.yml").read_text()
        match = re.search(
            r'      - name: Install Maven 3\.10\.2 with bounded retries\n'
            r'        shell: bash\n        run: \|\n((?:          .*\n|\n)+)',
            workflow,
        )
        self.assertIsNotNone(match, "Maven installer shell block not found")
        script = "\n".join(
            line[10:] if line.startswith("          ") else ""
            for line in match.group(1).splitlines()
        )
        result = subprocess.run(["bash", "-n"], input=script, text=True,
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
