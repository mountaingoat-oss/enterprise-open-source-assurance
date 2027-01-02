import unittest

from scripts.remediation.version_intelligence import RegistryLookupError, analyze_version_candidates, _maven_versions


class VersionIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.package = {
            "package_id": "pkg-1",
            "ecosystem": "npm",
            "namespace": None,
            "name": "demo-package",
            "version": "1.4.0",
            "purl": "pkg:npm/demo-package@1.4.0",
        }
        self.advisory = {
            "id": "GHSA-DEMO",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "demo-package"},
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0.0.0"}, {"fixed": "1.5.0"}],
                }],
            }],
        }

    def test_npm_candidate_is_registry_confirmed_and_clears_range(self):
        def fetch(url):
            return {
                "versions": {
                    "1.5.0": {},
                    "1.6.0": {},
                    "2.0.0": {},
                },
                "time": {"1.5.0": "2026-01-01T00:00:00Z"},
            }

        result = analyze_version_candidates(self.package, [self.advisory], fetch_json=fetch)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["candidates"][0]["version"], "1.5.0")
        self.assertTrue(result["candidates"][0]["published"])
        self.assertEqual(result["candidates"][0]["security_status"], "clears_known_advisory_ranges")
        self.assertEqual(result["candidates"][0]["compatibility_status"], "not_assessed")
        self.assertIsNone(result["recommended_version"])
        self.assertEqual(result["preferred_version"], "1.5.0")
        self.assertEqual(result["preferred_version_status"], "provisional")
        self.assertIn("ascending version order", result["selection_rationale"])
        self.assertIn("lower upgrade impact", result["selection_strategy"])
        self.assertEqual(result["candidates"][0]["rank"], 1)

    def test_unpublished_fixed_boundary_is_excluded_but_published_safe_release_is_preferred(self):
        def fetch(url):
            return {"versions": {"1.6.0": {}}, "time": {}}

        result = analyze_version_candidates(self.package, [self.advisory], fetch_json=fetch)
        fixed = next(item for item in result["candidates"] if item["version"] == "1.5.0")
        self.assertFalse(fixed["published"])
        self.assertEqual(fixed["recommendation_status"], "requires_review")
        self.assertEqual(result["preferred_version"], "1.6.0")
        preferred = next(item for item in result["candidates"] if item["version"] == result["preferred_version"])
        self.assertTrue(preferred["published"])
        self.assertEqual(preferred["security_status"], "clears_known_advisory_ranges")

    def test_maven_registry_metadata_is_supported(self):
        package = {
            "package_id": "pkg-2", "ecosystem": "maven", "namespace": "org.example",
            "name": "demo", "version": "1.4.0", "purl": "pkg:maven/org.example/demo@1.4.0",
        }
        advisory = {
            "id": "GHSA-MAVEN",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "org.example:demo"},
                "ranges": [{"type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}],
            }],
        }

        def fetch(url):
            return {"response": {"docs": [
                {"v": "1.5.0", "timestamp": 1767225600000},
                {"v": "1.6.0", "timestamp": 1769904000000},
            ]}}

        result = analyze_version_candidates(package, [advisory], fetch_json=fetch, fetch_text=lambda _: "<metadata><versioning><versions><version>1.5.0</version><version>1.6.0</version></versions></versioning></metadata>")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["candidates"][0]["version"], "1.5.0")
        self.assertTrue(result["candidates"][0]["published"])
        self.assertEqual(result["candidates"][0]["registry_source"], "maven_central")
        self.assertEqual(result["registry_release_count"], 2)
        self.assertIsNone(result["recommended_version"])

    def test_ranking_prefers_stable_non_deprecated_same_major_release(self):
        def fetch(url):
            return {"versions": {"1.5.0-beta.1": {}, "1.5.0": {}, "2.0.0": {"deprecated": "Use 2.0.1"}}, "time": {}}
        result = analyze_version_candidates(self.package, [self.advisory], fetch_json=fetch)
        self.assertEqual(result["preferred_version"], "1.5.0")
        self.assertEqual(result["candidates"][0]["release_channel"], "stable")
        self.assertFalse(result["candidates"][0]["selection_factors"]["major_upgrade"])

    def test_registry_failure_fails_closed(self):
        def fetch(url):
            raise RegistryLookupError("network unavailable")

        result = analyze_version_candidates(self.package, [self.advisory], fetch_json=fetch)
        self.assertEqual(result["status"], "registry_unavailable")
        self.assertEqual(result["candidates"], [])

    def test_unsupported_ecosystem_returns_no_candidates(self):
        package = dict(self.package, ecosystem="pypi")
        result = analyze_version_candidates(package, [self.advisory], fetch_json=lambda _: {})
        self.assertEqual(result["status"], "unsupported_ecosystem")
        self.assertEqual(result["candidates"], [])

    def test_maven_registry_paginates_and_confirms_exact_release_versions(self):
        package = {
            "package_id": "rabbitmq", "ecosystem": "maven", "namespace": "com.rabbitmq",
            "name": "amqp-client", "version": "5.35.0",
            "purl": "pkg:maven/com.rabbitmq/amqp-client@5.35.0",
        }
        calls = []
        def fetch(url):
            calls.append(url)
            if "start=0" in url:
                return {"response": {"numFound": 201, "docs": [
                    {"v": f"5.{n}.0", "timestamp": 1767225600000} for n in range(1, 201)
                ]}}
            return {"response": {"numFound": 201, "docs": [{"v": "5.201.0", "timestamp": 1767225600000}]}}
        xml = "<metadata><versioning><versions><version>5.35.0</version><version>5.36.0</version><version>5.36.1</version><version>5.37.0</version></versions></versioning></metadata>"
        releases = _maven_versions(package, fetch, lambda _: xml)
        by_version = {item["version"]: item for item in releases}
        self.assertIn("5.36.0", by_version)
        self.assertIn("5.36.1", by_version)
        self.assertEqual(by_version["5.36.0"]["source"], "maven_central")
        self.assertEqual(len(by_version), 4)

    def test_npm_scoped_package_uses_complete_registry_identity(self):
        package = dict(self.package, namespace="@example", name="widget")
        requested = []
        def fetch(url):
            requested.append(url)
            return {"versions": {"1.5.0": {}, "1.6.0": {}}, "time": {}}
        result = analyze_version_candidates(package, [self.advisory], fetch_json=fetch)
        self.assertEqual(requested[0], "https://registry.npmjs.org/@example%2Fwidget")
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["candidates"][0]["published"])

    def test_npm_package_name_already_scoped_is_not_double_prefixed(self):
        package = dict(self.package, namespace="@example", name="@example/widget")
        requested = []
        def fetch(url):
            requested.append(url)
            return {"versions": {"1.5.0": {}, "1.6.0": {}}, "time": {}}
        analyze_version_candidates(package, [self.advisory], fetch_json=fetch)
        self.assertEqual(requested[0], "https://registry.npmjs.org/@example%2Fwidget")

    def test_no_newer_maven_release_with_last_affected_boundary_reports_upstream_fix_unavailable(self):
        package = {
            "package_id": "jjwt-impl", "ecosystem": "maven",
            "namespace": "io.jsonwebtoken", "name": "jjwt-impl",
            "version": "0.13.0",
            "purl": "pkg:maven/io.jsonwebtoken/jjwt-impl@0.13.0",
        }
        advisory = {
            "id": "GHSA-TEST",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "io.jsonwebtoken:jjwt-impl"},
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"last_affected": "0.13.0"}],
                }],
            }],
        }
        xml = "<metadata><versioning><versions><version>0.12.0</version><version>0.13.0</version></versions></versioning></metadata>"
        result = analyze_version_candidates(
            package, [advisory],
            fetch_json=lambda _: {"response": {"docs": []}},
            fetch_text=lambda _: xml,
        )
        self.assertEqual(result["status"], "no_upgrade_candidates")
        self.assertEqual(result["discovery_outcome"], "upstream_fix_unavailable")
        self.assertEqual(result["latest_published_version"], "0.13.0")
        self.assertEqual(result["advisory_boundaries"], [{
            "advisory_id": "GHSA-TEST", "event": "last_affected", "version": "0.13.0"
        }])
        self.assertIn("No vendor-fixed version is currently published", result["reason"])
        self.assertIsNone(result["preferred_version"])


if __name__ == "__main__":
    unittest.main()
