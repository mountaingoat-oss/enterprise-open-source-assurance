"""Regression tests for invoking the direct OSV assessment CLI."""
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DirectOsvAssessmentCliTests(unittest.TestCase):
    def test_script_invocation_resolves_package_imports(self):
        result = subprocess.run(
            [sys.executable, "scripts/direct_osv_assessment.py", "--help"],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--inventory", result.stdout)
        self.assertIn("--query-output", result.stdout)


if __name__ == "__main__":
    unittest.main()
