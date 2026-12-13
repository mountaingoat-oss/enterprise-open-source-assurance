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
