import unittest

from scripts.canonical_inventory import build_inventory, validate_purl


class CanonicalInventoryTests(unittest.TestCase):
    def setUp(self):
        self.commit = "a" * 40
        self.sbom = {
            "components": [
                {"type": "library", "name": "commons-text", "version": "1.10.0",
                 "purl": "pkg:maven/org.apache.commons/commons-text@1.10.0",
                 "bom-ref": "component-1"}
            ]
        }
        self.graph = {
            "schema_version": "1.4-reactor-transitive-batched-occurrences",
            "source_commit": self.commit,
            "collection_status": "complete",
            "modules_failed": 0,
            "integrity_errors": [],
            "resolution_completeness": {
                "unresolved_internal_reactor_dependency_count": 0
            },
            "graph_sha256": "b" * 64,
            "nodes": [
                {"raw": "org.apache.commons:commons-text:jar:1.10.0:compile",
                 "group_id": "org.apache.commons", "artifact_id": "commons-text",
                 "type": "jar", "classifier": None, "version": "1.10.0",
                 "scope": "compile", "declared_in_modules": ["nifi-api"],
                 "omitted_occurrences": 0, "annotations": []},
                {"raw": "org.example:helper:jar:2.0.0:compile",
                 "group_id": "org.example", "artifact_id": "helper",
                 "type": "jar", "classifier": None, "version": "2.0.0",
                 "scope": "compile", "declared_in_modules": ["nifi-api"],
                 "omitted_occurrences": 0, "annotations": []}
            ],
            "module_results": [
                {"module": "org.apache.nifi:nifi-api:jar:1.0",
                 "module_selector": "nifi-api",
                 "nodes": [
                     {"coordinate": "org.apache.commons:commons-text:jar:1.10.0:compile"},
                     {"coordinate": "org.example:helper:jar:2.0.0:compile"}
                 ],
                 "edges": [
                     {"from": "org.apache.nifi:nifi-api:jar:1.0",
                      "to": "org.apache.commons:commons-text:jar:1.10.0:compile",
                      "resolution_status": "selected", "occurrence_index": 0},
                     {"from": "org.apache.commons:commons-text:jar:1.10.0:compile",
                      "to": "org.example:helper:jar:2.0.0:compile",
                      "resolution_status": "omitted", "omission_reason": "duplicate",
                      "occurrence_index": 1}
                 ]}
            ]
        }

    def test_syft_and_maven_observations_reconcile_to_one_package(self):
        result = build_inventory(self.sbom, self.graph, "assessment-1", self.commit)
        package = [p for p in result["canonical_packages"] if p["name"] == "commons-text"]
        self.assertEqual(len(package), 1)
        pkg_id = package[0]["package_id"]
        observations = [o for o in result["package_observations"] if o["package_id"] == pkg_id]
        self.assertEqual({o["source"] for o in observations}, {"syft", "maven"})
        self.assertTrue(all(o["reconciliation_status"] == "matched" for o in observations))

    def test_distinct_versions_remain_distinct_packages(self):
        sbom = {"components": [
            {"type": "library", "name": "commons-text", "version": "1.10.0",
             "purl": "pkg:maven/org.apache.commons/commons-text@1.10.0"},
            {"type": "library", "name": "commons-text", "version": "1.11.0",
             "purl": "pkg:maven/org.apache.commons/commons-text@1.11.0"}
        ]}
        result = build_inventory(sbom, self.graph, "assessment-1", self.commit)
        matches = [p for p in result["canonical_packages"] if p["name"] == "commons-text"]
        self.assertEqual({p["version"] for p in matches}, {"1.10.0", "1.11.0"})

    def test_maven_module_associations_preserve_edge_occurrences(self):
        result = build_inventory(self.sbom, self.graph, "assessment-1", self.commit)
        commons_id = next(p["package_id"] for p in result["canonical_packages"]
                          if p["name"] == "commons-text")
        associations = [a for a in result["package_module_associations"]
                        if a["package_id"] == commons_id]
        self.assertEqual(len(associations), 1)
        self.assertEqual(associations[0]["module_selector"], "nifi-api")
        self.assertEqual(associations[0]["resolution_status"], "selected")

    def test_omitted_only_dependency_is_retained_but_not_active_exposure(self):
        result = build_inventory(self.sbom, self.graph, "assessment-1", self.commit)
        helper = next(p for p in result["canonical_packages"] if p["name"] == "helper")
        self.assertEqual(helper["dependency_presence"], "omitted_only")
        self.assertEqual(helper["exposure_status"], "omitted_dependency")
        self.assertFalse(helper["active_dependency"])
        self.assertEqual(helper["omitted_modules"], ["nifi-api"])
        self.assertEqual(helper["dependency_resolution_evidence"]["omitted_occurrences"], 1)

    def test_all_four_sources_land_as_independent_observations(self):
        osv_source = {"results": [{
            "source": {"path": "pom.xml", "type": "lockfile"},
            "packages": [{
                "package": {"ecosystem": "Maven", "name": "commons-text",
                            "version": "1.10.0"},
                "groups": [{"ids": ["CVE-2024-0001"], "max_severity": "7.5"}],
                "vulnerabilities": [{"id": "GHSA-test", "aliases": ["CVE-2024-0001"],
                                     "summary": "Example advisory"}]
            }]
        }]}
        osv_sbom = {"results": [{
            "source": {"path": "sbom.cdx.json", "type": "sbom"},
            "packages": [{
                "package": {"ecosystem": "Maven", "name": "commons-text",
                            "version": "1.10.0",
                            "purl": "pkg:maven/org.apache.commons/commons-text@1.10.0"},
                "groups": [{"ids": ["CVE-2024-0001"], "max_severity": "7.5"}],
                "vulnerabilities": [{"id": "CVE-2024-0001", "summary": "Example advisory"}]
            }]
        }]}
        result = build_inventory(
            self.sbom, self.graph, "assessment-1", self.commit,
            osv_source=osv_source, osv_sbom=osv_sbom,
        )
        sources = {item["source"] for item in result["package_observations"]}
        self.assertEqual(sources, {"syft", "maven", "osv-source", "osv-sbom"})
        osv_items = [item for item in result["package_observations"]
                     if item["source"] in {"osv-source", "osv-sbom"}]
        self.assertEqual(len(osv_items), 2)
        self.assertTrue(all(item["package_id"] for item in osv_items))
        self.assertEqual(
            {item["source"] for item in osv_items if item["reconciliation_status"] == "matched"},
            {"osv-source", "osv-sbom"},
        )

    def test_incomplete_graph_is_rejected(self):
        graph = dict(self.graph)
        graph["collection_status"] = "incomplete"
        with self.assertRaisesRegex(ValueError, "incomplete Maven graph"):
            build_inventory(self.sbom, graph, "assessment-1", self.commit)

    def test_invalid_purl_is_not_accepted_as_identity(self):
        canonical, metadata = validate_purl("not-a-purl")
        self.assertIsNone(canonical)
        self.assertEqual(metadata["status"], "unresolved")


if __name__ == "__main__":
    unittest.main()
