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
    def test_every_package_gets_an_explicit_outcome_and_versioned_purl_is_not_duplicated(self, request):
        request.side_effect = [
            {"results": [{"vulns": [{"id": "GHSA-1"}]}]},
            {"id": "GHSA-1", "affected": []},
        ]
        result = query_inventory(self.inventory)
        self.assertEqual(result["summary"]["packages_with_outcomes"], 2)
        self.assertEqual(result["package_results"][0]["query_status"], "queried")
        self.assertEqual(result["package_results"][1]["query_status"], "identity_unresolved")
        self.assertEqual(result["package_results"][0]["advisories"][0]["id"], "GHSA-1")
        batch_payload = request.call_args_list[0].args[1]
        self.assertEqual(batch_payload["queries"], [
            {"package": {"purl": "pkg:maven/org.example/demo@1.2.0"}}
        ])
        self.assertNotIn("version", batch_payload["queries"][0])

    @patch("scripts.osv_direct_query._request_json")
    def test_omitted_only_dependency_is_not_queried_but_gets_explicit_outcome(self, request):
        result = query_inventory({
            "canonical_packages": [
                {"package_id": "p1", "purl": "pkg:maven/org.example/demo@1.2.0",
                 "version": "1.2.0", "dependency_presence": "omitted_only",
                 "exposure_status": "omitted_dependency", "active_dependency": False}
            ]
        })
        self.assertEqual(result["package_results"][0]["query_status"], "omitted_dependency")
        self.assertEqual(result["package_results"][0]["advisories"], [])
        self.assertEqual(result["summary"]["packages_with_outcomes"], 1)
        request.assert_not_called()

    @patch("scripts.osv_direct_query._request_json")
    def test_unversioned_purl_uses_top_level_version(self, request):
        request.return_value = {"results": [{"vulns": []}]}
        result = query_inventory({
            "canonical_packages": [
                {"package_id": "p1", "purl": "pkg:maven/org.example/demo", "version": "1.2.0"}
            ]
        })
        self.assertEqual(result["package_results"][0]["query_status"], "queried")
        self.assertEqual(request.call_args.args[1]["queries"], [{
            "package": {"purl": "pkg:maven/org.example/demo"},
            "version": "1.2.0",
        }])

    @patch("scripts.osv_direct_query._request_json")
    def test_querybatch_pagination_retries_only_queries_with_next_page_token(self, request):
        request.side_effect = [
            {"results": [
                {"vulns": [{"id": "GHSA-1"}], "next_page_token": "page-one"},
                {"vulns": []},
            ]},
            {"results": [{"vulns": [{"id": "GHSA-2"}]}]},
            {"id": "GHSA-1", "affected": []},
            {"id": "GHSA-2", "affected": []},
        ]
        result = query_inventory({
            "canonical_packages": [
                {"package_id": "p1", "purl": "pkg:maven/a/one@1", "version": "1"},
                {"package_id": "p2", "purl": "pkg:maven/a/two@2", "version": "2"},
            ]
        })
        followup = request.call_args_list[1].args[1]["queries"]
        self.assertEqual(followup, [{
            "package": {"purl": "pkg:maven/a/one@1"},
            "page_token": "page-one",
        }])
        self.assertEqual(result["package_results"][0]["advisory_ids"], ["GHSA-1", "GHSA-2"])
        self.assertEqual(result["package_results"][1]["query_status"], "queried")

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

    def test_unsupported_purl_type_is_explicitly_not_supported(self):
        result = query_inventory({
            "canonical_packages": [
                {"package_id": "p9", "purl": "pkg:unknown/a@1.0", "version": "1.0"}
            ]
        })
        self.assertEqual(result["package_results"][0]["query_status"], "not_supported")
        self.assertEqual(result["summary"]["not_supported_packages"], 1)

    @patch("scripts.osv_direct_query._request_json")
    def test_partial_advisory_retrieval_is_explicit(self, request):
        request.side_effect = [
            {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "GHSA-2"}]}]},
            {"id": "GHSA-1", "affected": []},
            RuntimeError("HTTP 503"),
        ]
        result = query_inventory({
            "canonical_packages": [
                {"package_id": "p1", "purl": "pkg:maven/a/b@1", "version": "1"}
            ]
        })
        outcome = result["package_results"][0]
        self.assertEqual(outcome["query_status"], "query_failed")
        self.assertEqual(outcome["advisory_retrieval_status"], "partial")
        self.assertEqual(len(outcome["advisories"]), 1)
        self.assertEqual(len(outcome["advisory_fetch_failures"]), 1)
        self.assertEqual(result["summary"]["packages_with_partial_advisory_retrieval"], 1)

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

    @patch("scripts.osv_direct_query._request_json")
    def test_conflicting_purl_and_inventory_versions_are_identity_unresolved(self, request):
        result = query_inventory({
            "canonical_packages": [{
                "package_id": "p1",
                "purl": "pkg:maven/org.example/demo@1.2.0",
                "version": "1.3.0",
            }]
        })
        self.assertEqual(result["package_results"][0]["query_status"], "identity_unresolved")
        self.assertIn("conflicts", result["package_results"][0]["reason"])
        request.assert_not_called()

    @patch("scripts.osv_direct_query._request_json")
    def test_unversioned_purl_with_version_is_queried_using_separate_version(self, request):
        request.return_value = {"results": [{"vulns": []}]}
        result = query_inventory({
            "canonical_packages": [{
                "package_id": "p1",
                "purl": "pkg:maven/org.example/demo",
                "version": "1.2.0",
            }]
        })
        self.assertEqual(result["package_results"][0]["query_status"], "queried")
        self.assertEqual(
            request.call_args.args[1]["queries"],
            [{"package": {"purl": "pkg:maven/org.example/demo"}, "version": "1.2.0"}],
        )
        self.assertEqual(
            result["package_results"][0]["query_evidence"]["version_location"],
            "query.version",
        )

    @patch("scripts.osv_direct_query._request_json")
    def test_advisory_document_id_mismatch_is_failed_closed_and_cached(self, request):
        request.side_effect = [
            {"results": [{"vulns": [{"id": "GHSA-expected"}]}]},
            {"id": "GHSA-other", "affected": []},
        ]
        inventory = {
            "canonical_packages": [
                {"package_id": "p1", "purl": "pkg:maven/a/b@1", "version": "1"},
                {"package_id": "p2", "purl": "pkg:maven/c/d@1", "version": "1"},
            ]
        }
        # Both packages receive the same advisory ID; the bad document is fetched once.
        request.side_effect = [
            {"results": [{"vulns": [{"id": "GHSA-expected"}]}, {"vulns": [{"id": "GHSA-expected"}]}]},
            {"id": "GHSA-other", "affected": []},
        ]
        result = query_inventory(inventory)
        self.assertEqual(request.call_count, 2)
        self.assertEqual(
            [x["query_status"] for x in result["package_results"]],
            ["query_failed", "query_failed"],
        )
        self.assertEqual(
            [x["advisory_retrieval_status"] for x in result["package_results"]],
            ["failed", "failed"],
        )

    @patch("scripts.osv_direct_query._request_json")
    def test_malformed_advisory_reference_is_not_silently_ignored(self, request):
        request.return_value = {"results": [{"vulns": [{"modified": "2026-01-01"}]}]}
        result = query_inventory({
            "canonical_packages": [{
                "package_id": "p1", "purl": "pkg:maven/a/b@1", "version": "1"
            }]
        })
        self.assertEqual(result["package_results"][0]["query_status"], "query_failed")
        self.assertIn("Malformed OSV advisory reference", result["package_results"][0]["reason"])

    def test_non_positive_batch_size_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "positive integer"):
            query_inventory(self.inventory, batch_size=0)


if __name__ == "__main__":
    unittest.main()
