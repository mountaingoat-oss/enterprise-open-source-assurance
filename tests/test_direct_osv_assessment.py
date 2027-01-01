import unittest

from scripts.direct_osv_assessment import assess_inventory


class DirectOsvAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {
            "assessment_id": "assessment-1",
            "source_commit": "deadbeef",
            "canonical_packages": [
                {"package_id": "p1", "purl": "pkg:maven/org.example/demo@1.4.0",
                 "ecosystem": "maven", "namespace": "org.example", "name": "demo",
                 "version": "1.4.0"},
                {"package_id": "p2", "purl": None, "ecosystem": "maven",
                 "namespace": None, "name": "unknown", "version": None},
            ],
        }

    def test_all_packages_have_query_outcomes_and_advisory_is_evaluated(self):
        query = {
            "package_results": [
                {"package_id": "p1", "query_status": "queried", "advisory_ids": ["GHSA-1"],
                 "advisories": [{"id": "GHSA-1", "affected": [{
                     "package": {"ecosystem": "Maven", "name": "org.example:demo"},
                     "ranges": [{"type": "ECOSYSTEM",
                                 "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}]}]}]},
                {"package_id": "p2", "query_status": "identity_unresolved",
                 "reason": "missing identity", "advisory_ids": [], "advisories": []},
            ]
        }
        result = assess_inventory(self.inventory, query)
        self.assertEqual(result["summary"]["packages_with_query_outcomes"], 2)
        self.assertEqual(result["summary"]["version_assessments"], 1)
        self.assertEqual(result["findings"][0]["version_status"], "affected")
        self.assertEqual(result["findings"][0]["applicability_status"], "not_assessed")
        self.assertEqual(result["package_query_outcomes"][1]["query_status"], "identity_unresolved")

    def test_omitted_dependency_is_inventory_only_not_a_vulnerability_finding(self):
        inventory = dict(self.inventory)
        inventory["canonical_packages"] = self.inventory["canonical_packages"] + [
            {"package_id": "p3", "purl": "pkg:maven/org.example/old@1.0",
             "ecosystem": "maven", "namespace": "org.example", "name": "old",
             "version": "1.0", "dependency_presence": "omitted_only",
             "exposure_status": "omitted_dependency", "active_dependency": False}
        ]
        query = {"package_results": [
            {"package_id": "p1", "query_status": "queried", "advisory_ids": [],
             "advisories": [], "advisory_fetch_failures": [], "advisory_retrieval_status": "not_applicable"},
            {"package_id": "p2", "query_status": "identity_unresolved", "advisory_ids": [],
             "advisories": [], "advisory_fetch_failures": [], "advisory_retrieval_status": "not_attempted"},
            {"package_id": "p3", "query_status": "omitted_dependency", "advisory_ids": [],
             "advisories": [], "advisory_fetch_failures": [], "advisory_retrieval_status": "not_applicable"}
        ]}
        result = assess_inventory(inventory, query)
        self.assertFalse(any(item["package_id"] == "p3" for item in result["findings"]))
        outcome = next(item for item in result["package_query_outcomes"] if item["package_id"] == "p3")
        self.assertEqual(outcome["exposure_status"], "omitted_dependency")
        self.assertEqual(outcome["query_status"], "omitted_dependency")

    def test_not_supported_outcome_is_preserved(self):
        query = {"package_results": [
            {"package_id": "p1", "query_status": "not_supported", "reason": "unsupported PURL",
             "advisory_ids": [], "advisories": [], "advisory_fetch_failures": [],
             "advisory_retrieval_status": "not_attempted"},
            {"package_id": "p2", "query_status": "identity_unresolved",
             "advisory_ids": [], "advisories": []},
        ]}
        result = assess_inventory(self.inventory, query)
        self.assertEqual(result["summary"]["query_status_counts"]["not_supported"], 1)
        self.assertEqual(result["package_query_outcomes"][0]["query_status"], "not_supported")

    def test_partial_advisory_fetch_failure_keeps_successful_finding_and_failure_evidence(self):
        query = {"package_results": [
            {"package_id": "p1", "query_status": "query_failed", "advisory_ids": ["GHSA-1", "GHSA-2"],
             "advisories": [{"id": "GHSA-1", "affected": [{
                 "package": {"ecosystem": "Maven", "name": "org.example:demo"},
                 "ranges": [{"type": "ECOSYSTEM",
                             "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}]}]}],
             "advisory_fetch_failures": [{"advisory_id": "GHSA-2", "reason": "HTTP 503"}],
             "advisory_retrieval_status": "partial"},
            {"package_id": "p2", "query_status": "identity_unresolved",
             "advisory_ids": [], "advisories": []},
        ]}
        result = assess_inventory(self.inventory, query)
        self.assertEqual(result["summary"]["version_assessments"], 1)
        self.assertEqual(result["summary"]["advisory_fetch_failures"], 1)
        self.assertEqual(result["package_query_outcomes"][0]["advisory_retrieval_status"], "partial")

    def test_missing_package_outcome_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "coverage mismatch"):
            assess_inventory(self.inventory, {"package_results": []})

    def test_query_failure_is_preserved(self):
        query = {"package_results": [
            {"package_id": "p1", "query_status": "query_failed", "reason": "HTTP 503",
             "advisory_ids": [], "advisories": []},
            {"package_id": "p2", "query_status": "identity_unresolved",
             "advisory_ids": [], "advisories": []},
        ]}
        result = assess_inventory(self.inventory, query)
        self.assertEqual(result["summary"]["query_status_counts"]["query_failed"], 1)
        self.assertEqual(result["summary"]["version_assessments"], 0)


if __name__ == "__main__":
    unittest.main()
