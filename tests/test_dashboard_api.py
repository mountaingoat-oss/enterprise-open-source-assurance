import json
import os
import tempfile
import unittest

_tmp = tempfile.TemporaryDirectory()
os.environ["AUTH_DISABLED"] = "true"
os.environ["EOSA_DATA_DIR"] = _tmp.name

from fastapi.testclient import TestClient
from dashboard import app as dashboard_module

class DashboardApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(dashboard_module.app)

    def setUp(self):
        # Each API test starts from an independent register; SQLite is shared by
        # the TestClient for the lifetime of this test module.
        with dashboard_module.database() as conn:
            dashboard_module.write_state(conn, dashboard_module.new_register("Apache NiFi"))
        dashboard_module.EOSA_INGEST_TOKEN = ""

    def test_health_and_local_identity(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)
        self.assertEqual(self.client.get("/api/me").json()["email"], "local-development")

    def test_private_mode_rejects_anonymous_api_requests(self):
        previous = dashboard_module.AUTH_DISABLED
        dashboard_module.AUTH_DISABLED = False
        try:
            self.assertEqual(self.client.get("/api/dashboard").status_code, 401)
            # The API must reject anonymous access. Login itself depends on
            # external OIDC configuration and is tested in the provider smoke test.
            self.assertEqual(self.client.get("/").status_code, 503)
        finally:
            dashboard_module.AUTH_DISABLED = previous

    def test_github_machine_ingestion_auth_idempotency_and_conflict(self):
        dashboard_module.EOSA_INGEST_TOKEN = "test-machine-token"
        headers = {"Authorization": "Bearer test-machine-token"}
        envelope = {
            "assessment_id": "github-run-9001",
            "source_commit": "a" * 40,
            "product": "Apache NiFi",
            "findings_document": {"schema_version": "1.0", "findings": [{
                "primary_advisory_id": "GHSA-MACHINE-0001",
                "ecosystem": "Maven", "package_name": "org.example:machine-lib",
                "package_version": "2.0.0", "severity": "HIGH",
                "scanner_sources": ["osv-sbom"], "source_files": ["pom.xml"],
                "purl": "pkg:maven/org.example/machine-lib@2.0.0", "fixed_versions": [],
                "advisory_ids": ["GHSA-MACHINE-0001"]
            }]},
            "impact_document": {"schema_version": "1.0", "impacted_findings": [{
                "ecosystem": "Maven", "package_name": "org.example:machine-lib",
                "package_version": "2.0.0", "purl": "pkg:maven/org.example/machine-lib@2.0.0",
                "advisory_id": "GHSA-MACHINE-0001", "status": "resolved_dependency_match",
                "maven_identity": {"group_id": "org.example", "artifact_id": "machine-lib", "version": "2.0.0"},
                "impacted_module_count": 1, "module_matches": [{"module": "org.example:nifi-module:1.0",
                    "module_selector": "nifi-module", "scope_class": "production", "dependency_depth": 2,
                    "selected_paths": [["org.example:nifi-module:pom:1.0", "org.example:wrapper:jar:1.0:compile", "org.example:machine-lib:jar:2.0.0:compile"]]}]
            }], "unmatched_findings": [], "out_of_scope_findings": []}
        }
        url = "/api/assessments/ingest/github"
        denied = self.client.post(url, json=envelope)
        self.assertEqual(denied.status_code, 401)
        first = self.client.post(url, json=envelope, headers=headers)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertFalse(first.json()["duplicate"])
        self.assertEqual(first.json()["impact_records_attached"], 1)
        dashboard = self.client.get("/api/dashboard").json()
        machine = next(x for x in dashboard["findings"] if x["advisory_id"] == "GHSA-MACHINE-0001")
        self.assertEqual(machine["latest_module_impact"]["status"], "resolved_dependency_match")
        self.assertEqual(machine["latest_module_impact"]["module_matches"][0]["module"], "org.example:nifi-module:1.0")
        retry = self.client.post(url, json=envelope, headers=headers)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertTrue(retry.json()["duplicate"])
        changed = json.loads(json.dumps(envelope))
        changed["findings_document"]["findings"][0]["severity"] = "CRITICAL"
        conflict = self.client.post(url, json=changed, headers=headers)
        self.assertEqual(conflict.status_code, 409)

    def test_github_machine_ingestion_rejects_invalid_payload(self):
        dashboard_module.EOSA_INGEST_TOKEN = "test-machine-token"
        headers = {"Authorization": "Bearer test-machine-token"}
        response = self.client.post("/api/assessments/ingest/github",
            content=b"not-json", headers={**headers, "Content-Type": "application/json"})
        self.assertEqual(response.status_code, 400)

    def test_graph_machine_ingestion_paths_bypass_browser_origin_check_but_keep_token_auth(self):
        previous_auth_disabled = dashboard_module.AUTH_DISABLED
        dashboard_module.AUTH_DISABLED = False
        dashboard_module.EOSA_INGEST_TOKEN = "test-machine-token"
        headers = {"Authorization": "Bearer test-machine-token",
                   "Content-Type": "application/json"}
        try:
            # GitHub Actions sends server-to-server requests without a browser Origin.
            # These must reach route-level payload validation, not return middleware 403.
            chunk = self.client.post("/api/graphs/ingest/github/chunk",
                                     content=b"{}", headers=headers)
            finalize = self.client.post("/api/graphs/ingest/github/finalize",
                                        content=b"{}", headers=headers)
            self.assertEqual(chunk.status_code, 400, chunk.text)
            self.assertEqual(finalize.status_code, 400, finalize.text)
            denied = self.client.post("/api/graphs/ingest/github/chunk",
                                      content=b"{}", headers={"Content-Type": "application/json"})
            self.assertEqual(denied.status_code, 401, denied.text)
            blocked = self.client.post("/api/findings/example/decision",
                                       json={"disposition": "applicable"})
            self.assertEqual(blocked.status_code, 403, blocked.text)
            self.assertEqual(blocked.text, "Cross-origin request rejected")
        finally:
            dashboard_module.AUTH_DISABLED = previous_auth_disabled
            dashboard_module.EOSA_INGEST_TOKEN = ""

    def test_import_decide_remediate_and_history(self):
        finding = {
            "primary_advisory_id": "GHSA-TEST-0001",
            "ecosystem": "pypi",
            "package_name": "demo-package",
            "package_version": "1.2.3",
            "severity": "HIGH",
            "scanner_sources": ["osv-source"],
            "source_files": ["requirements.txt"],
            "purl": "pkg:pypi/demo-package@1.2.3",
            "fixed_versions": ["1.2.4"],
            "advisory_ids": ["GHSA-TEST-0001"]
        }
        response = self.client.post("/api/assessments/ingest", data={
            "assessment_id": "test-run-001", "source_commit": "abc123"
        }, files={"findings_file": ("vulnerability-findings.json",
            json.dumps({"findings": [finding]}), "application/json")})
        self.assertEqual(response.status_code, 200, response.text)
        dashboard = self.client.get("/api/dashboard").json()
        self.assertEqual(dashboard["total"], 1)
        finding_id = dashboard["findings"][0]["finding_id"]

        decision = self.client.post(f"/api/findings/{finding_id}/decision", json={
            "disposition": "applicable", "rationale": "Confirmed for test",
            "evidence_references": ["review/test.md"]
        })
        self.assertEqual(decision.status_code, 200, decision.text)
        remediation = self.client.post(f"/api/findings/{finding_id}/remediation", json={
            "status": "planned", "rationale": "Plan test upgrade",
            "owner": "platform-team", "evidence_references": ["ticket/123"]
        })
        self.assertEqual(remediation.status_code, 200, remediation.text)
        detail = self.client.get(f"/api/findings/{finding_id}").json()
        self.assertEqual(detail["disposition"], "applicable")
        self.assertEqual(detail["remediation_status"], "planned")
        self.assertEqual(len(detail["decision_history"]), 1)
        self.assertEqual(detail["decision_history"][0]["reviewer"], "local-development")
        self.assertEqual(len(detail["remediation_history"]), 1)

        duplicate = self.client.post("/api/assessments/ingest", data={
            "assessment_id": "test-run-001", "source_commit": "abc123"
        }, files={"findings_file": ("vulnerability-findings.json",
            json.dumps({"findings": [finding]}), "application/json")})
        self.assertEqual(duplicate.status_code, 400)

if __name__ == "__main__":
    unittest.main()
