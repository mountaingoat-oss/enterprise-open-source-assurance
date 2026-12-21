import subprocess
import unittest
from pathlib import Path


class MavenInstallerWorkflowTests(unittest.TestCase):
    def test_installer_uses_bounded_retry_and_pinned_version(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/maven-reactor-transitive-resolver.yml").read_text()
        self.assertIn('MAVEN_VERSION="3.10.2"', workflow)
        self.assertIn('for attempt in 1 2 3 4', workflow)
        self.assertIn("Retrying Maven installation", workflow)
        self.assertIn("dlcdn.apache.org/maven", workflow)
        self.assertIn("repo.maven.apache.org/maven2", workflow)
        self.assertIn("sha512sum", workflow)
        self.assertIn('grep -F "Apache Maven $MAVEN_VERSION"', workflow)

    def test_embedded_installer_shell_is_valid(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/maven-reactor-transitive-resolver.yml").read_text()
        lines = workflow.splitlines()
        start = next(
            (i for i, line in enumerate(lines)
             if line.startswith("      - name: Install Maven 3.10.2 with mirror fallback")),
            None,
        )
        self.assertIsNotNone(start, "Maven installer step not found")
        self.assertEqual(lines[start + 1].strip(), "shell: bash")
        self.assertEqual(lines[start + 2].strip(), "run: |")
        script_lines = []
        for line in lines[start + 3:]:
            if line and not line.startswith("          "):
                break
            script_lines.append(line[10:] if line.startswith("          ") else "")
        script = "\n".join(script_lines)
        result = subprocess.run(["bash", "-n"], input=script, text=True,
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
