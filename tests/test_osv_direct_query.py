import unittest
from unittest.mock import patch

from scripts.osv_direct_query import query_inventory


class DirectOsvQueryTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {
            "assessment_id": "a1",
            "source_commit": "deadbeef",
            "canonical_packages": [
                {"package_id": "p1", "purl": "pkg:maven/org.example/demo@1.2.0", "version": "1.2.0"},
                {"package_id": "p2", "purl": None, "version": "1.0"},
            ],
        }

    @patch("scripts.osv_direct_query._request_json")
    def test_every_package_gets_an_explicit_outcome(self, request):
        request.side_effect = [
            {"results": [{"vulns": [{"id": "GHSA-1"}]}]},
            {"id": "GHSA-1", "affected": []},
        ]
        result = query_inventory(self.inventory)
        self.assertEqual(result["summary"]["packages_with_outcomes"], 2)
        self.assertEqual(result["package_results"][0]["query_status"], "queried")
        self.assertEqual(result["package_results"][1]["query_status"], "identity_unresolved")
        self.assertEqual(result["package_results"][0]["advisories"][0]["id"], "GHSA-1")

    @patch("scripts.osv_direct_query._request_json")
    def test_querybatch_failure_is_recorded_for_each_package_in_batch(self, request):
        inventory = {
            "canonical_packages": [
                {"package_id": "p1", "purl": "pkg:maven/a/b@1", "version": "1"},
                {"package_id": "p2", "purl": "pkg:maven/c/d@2", "version": "2"},
            ]
        }
        request.side_effect = RuntimeError("HTTP 503")
        result = query_inventory(inventory)
        self.assertEqual(
            [item["query_status"] for item in result["package_results"]],
            ["query_failed", "query_failed"],
        )
        self.assertEqual(result["summary"]["packages_with_outcomes"], 2)

    @patch("scripts.osv_direct_query._request_json")
    def test_empty_advisory_result_is_still_a_successful_query(self, request):
        request.return_value = {"results": [{"vulns": []}]}
        result = query_inventory({
            "canonical_packages": [
                {"package_id": "p1", "purl": "pkg:maven/a/b@1", "version": "1"}
            ]
        })
        self.assertEqual(result["package_results"][0]["query_status"], "queried")
        self.assertEqual(result["package_results"][0]["advisory_ids"], [])


if __name__ == "__main__":
    unittest.main()
