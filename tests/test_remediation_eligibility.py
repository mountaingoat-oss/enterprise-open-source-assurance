import unittest

from scripts.remediation.eligibility import bind_package_advisories, evaluate_remediation_eligibility


class RemediationEligibilityTests(unittest.TestCase):
    def setUp(self):
        self.package = {"package_id": "pkg-1", "ecosystem": "maven", "namespace": "org.example",
                        "name": "demo", "version": "1.4.0",
                        "purl": "pkg:maven/org.example/demo@1.4.0"}
        self.finding = {"package_id": "pkg-1", "purl": self.package["purl"],
                        "primary_advisory_id": "GHSA-DEMO", "affected_versions": [],
                        "affected_ranges": [{"type": "ECOSYSTEM", "events": [
                            {"introduced": "1.0.0"}, {"fixed": "1.5.0"}]}],
                        "source_files": ["osv.json"], "observation_ids": ["obs-1"]}

    def test_bind_requires_exact_package_id_and_purl(self):
        doc = {"findings": [self.finding, dict(self.finding, package_id="other"),
                            dict(self.finding, purl="pkg:maven/org.example/demo@1.5.0")]}
        bound = bind_package_advisories(self.package, doc)
        self.assertEqual([item["advisory_id"] for item in bound], ["GHSA-DEMO"])

    def test_affected_installed_version_and_safe_candidate_is_eligible(self):
        result = evaluate_remediation_eligibility(self.package, "1.5.0", [
            {"advisory_id": "GHSA-DEMO", "affected_ranges": self.finding["affected_ranges"]}])
        self.assertTrue(result["eligible"])
        self.assertEqual(result["status"], "eligible")

    def test_candidate_still_inside_affected_range_is_inconclusive(self):
        result = evaluate_remediation_eligibility(self.package, "1.4.9", [
            {"advisory_id": "GHSA-DEMO", "affected_ranges": self.finding["affected_ranges"]}])
        self.assertFalse(result["eligible"])
        self.assertEqual(result["status"], "inconclusive")

    def test_missing_advisory_evidence_is_inconclusive(self):
        result = evaluate_remediation_eligibility(self.package, "1.5.0", [])
        self.assertFalse(result["eligible"])
        self.assertEqual(result["status"], "inconclusive")

    def test_uncomparable_range_does_not_authorize_edit(self):
        evidence = [{"advisory_id": "GHSA-DEMO", "affected_ranges": [{"events": [
            {"introduced": "1.0.0"}, {"fixed": "1.5.0-custom"}]}]}]
        result = evaluate_remediation_eligibility(self.package, "1.6.0", evidence)
        self.assertFalse(result["eligible"])
        self.assertEqual(result["status"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
