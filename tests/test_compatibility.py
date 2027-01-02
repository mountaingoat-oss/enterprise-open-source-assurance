import unittest

from scripts.remediation.compatibility import evaluate_compatibility


class CompatibilityEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.commit = "a" * 40
        self.checks = {
            "advisory_eligibility": {"status": "passed"},
            "ownership": {"status": "passed"},
            "execution_integrity": {"status": "passed"},
            "dependency_resolution": {"status": "passed"},
            "dependency_conflicts": {"status": "passed"},
            "build": {"status": "passed"},
            "unit_tests": {"status": "passed"},
            "integration_tests": {"status": "passed"},
            "api_compatibility": {"status": "passed"},
        }

    def test_all_required_checks_pass(self):
        result = evaluate_compatibility(self.checks, source_commit=self.commit, candidate_version="1.2.3")
        self.assertEqual(result["status"], "passed")
        self.assertTrue(result["recommendation_eligible"])
        self.assertNotIn("security_reassessment", result["required_checks"])
        self.assertNotIn("security_reassessment", result["checks"])
        self.assertIsNone(result["recommendation"])

    def test_failed_required_check_fails(self):
        self.checks["build"] = {"status": "failed", "summary": "Compilation failed"}
        result = evaluate_compatibility(self.checks, source_commit=self.commit, candidate_version="1.2.3")
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["recommendation_eligible"])

    def test_missing_required_check_is_inconclusive(self):
        del self.checks["unit_tests"]
        result = evaluate_compatibility(self.checks, source_commit=self.commit, candidate_version="1.2.3")
        self.assertEqual(result["status"], "inconclusive")
        self.assertFalse(result["recommendation_eligible"])

    def test_optional_missing_check_is_warning(self):
        self.checks["integration_tests"] = {"status": "not_run"}
        result = evaluate_compatibility(self.checks, source_commit=self.commit, candidate_version="1.2.3")
        self.assertEqual(result["status"], "passed_with_warnings")
        self.assertFalse(result["recommendation_eligible"])

    def test_no_tests_defined_is_accepted_but_not_release_eligible(self):
        self.checks["unit_tests"] = {
            "status": "no_tests_defined",
            "summary": "Selected modules contain no test sources.",
        }
        result = evaluate_compatibility(self.checks, source_commit=self.commit, candidate_version="1.2.3")
        self.assertEqual(result["checks"]["unit_tests"]["status"], "no_tests_defined")
        self.assertEqual(result["status"], "passed_with_warnings")
        self.assertIn("unit_tests", result["warnings"])
        self.assertFalse(result["recommendation_eligible"])

    def test_worker_passed_with_warnings_status_is_accepted_but_not_release_eligible(self):
        self.checks["unit_tests"] = {
            "status": "passed_with_warnings",
            "summary": "Some selected modules have no tests defined.",
        }
        result = evaluate_compatibility(self.checks, source_commit=self.commit, candidate_version="1.2.3")
        self.assertEqual(result["status"], "passed_with_warnings")
        self.assertIn("unit_tests", result["warnings"])
        self.assertFalse(result["recommendation_eligible"])

    def test_incomplete_required_evidence_takes_precedence_over_warnings(self):
        self.checks["unit_tests"] = {"status": "no_tests_defined"}
        self.checks["build"] = {"status": "inconclusive"}
        result = evaluate_compatibility(self.checks, source_commit=self.commit, candidate_version="1.2.3")
        self.assertEqual(result["status"], "inconclusive")
        self.assertFalse(result["recommendation_eligible"])

    def test_invalid_status_rejected(self):
        self.checks["build"] = {"status": "green"}
        with self.assertRaises(ValueError):
            evaluate_compatibility(self.checks, source_commit=self.commit, candidate_version="1.2.3")

    def test_invalid_commit_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_compatibility(self.checks, source_commit="main", candidate_version="1.2.3")


if __name__ == "__main__":
    unittest.main()
