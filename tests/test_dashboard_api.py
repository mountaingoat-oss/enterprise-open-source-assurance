import json
import os
import tempfile
import unittest
from unittest.mock import patch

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

    def test_normalized_graph_ingestion_is_assessment_scoped_and_idempotent(self):
        dashboard_module.EOSA_INGEST_TOKEN = "test-machine-token"
        headers = {"Authorization": "Bearer test-machine-token"}
        assessment_id = "normalized-graph-test"
        commit = "e" * 40
        with dashboard_module.database() as conn:
            conn.execute(dashboard_module.text("INSERT INTO assessment_inventory (assessment_id,source_commit,product,inventory_document,vulnerability_document) VALUES (:id,:commit,:product,:inventory,:vulnerabilities)"), {
                "id": assessment_id, "commit": commit, "product": "Apache NiFi",
                "inventory": json.dumps({"canonical_packages": []}), "vulnerabilities": json.dumps({"findings": []})})
        graph = {
            "schema_version": "1.0", "assessment_id": assessment_id,
            "source_repository": "mountaingoat-oss/nifi", "source_commit": commit,
            "product": "Apache NiFi", "collector": {"name": "test", "version": "1"},
            "ecosystem": "npm", "collection_status": "complete",
            "completeness": {"modules_collected": 1, "nodes_collected": 2, "edges_collected": 1},
            "modules": [{"module_id": "m1", "module_name": "web", "module_path": ".", "root_node_ids": ["n1"], "source_files": ["package.json"], "collection_status": "complete"}],
            "nodes": [{"node_id": "n1", "identity_status": "resolved", "package_name": "web", "version": "1.0.0", "purl": "pkg:npm/web@1.0.0", "canonical_package_id": None, "source_evidence": [{"file": "package.json", "evidence_type": "manifest"}]}, {"node_id": "n2", "identity_status": "resolved", "package_name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0", "canonical_package_id": "pkg-1", "source_evidence": [{"file": "package-lock.json", "evidence_type": "lockfile"}]}],
            "edges": [{"edge_id": "e1", "from_node_id": "n1", "to_node_id": "n2", "relationship": "depends_on", "scope": "production", "resolution_status": "selected", "source_evidence": [{"file": "package-lock.json", "evidence_type": "lockfile"}], "attributes": {"module_selector": "."}}],
        }
        metadata = {key: value for key, value in graph.items() if key not in ("modules", "nodes", "edges")}
        parts = [
            {"modules": graph["modules"], "nodes": [], "edges": []},
            {"modules": [], "nodes": graph["nodes"], "edges": []},
            {"modules": [], "nodes": [], "edges": graph["edges"]},
        ]
        chunks = [{
            "assessment_id": assessment_id, "ecosystem": "npm", "source_commit": commit,
            "product": "Apache NiFi", "chunk_index": index, "total_chunks": len(parts),
            "graph_metadata": metadata, **part,
        } for index, part in enumerate(parts)]

        first = self.client.post("/api/graphs/normalized/ingest/chunk", json=chunks[0], headers=headers)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertFalse(first.json()["duplicate"])
        for chunk in chunks[1:]:
            uploaded = self.client.post("/api/graphs/normalized/ingest/chunk", json=chunk, headers=headers)
            self.assertEqual(uploaded.status_code, 200, uploaded.text)

        progress = self.client.get(
            f"/api/graphs/normalized/ingest/status/{assessment_id}", headers=headers)
        self.assertEqual(progress.status_code, 200, progress.text)
        self.assertEqual(progress.json()["status"], "in_progress")
        self.assertEqual(progress.json()["graphs"]["npm"]["status"], "ready_to_finalize")
        self.assertEqual(progress.json()["graphs"]["npm"]["staged_chunks"], 3)
        self.assertEqual(progress.json()["graphs"]["npm"]["nodes"], 2)

        retry = self.client.post("/api/graphs/normalized/ingest/chunk", json=chunks[1], headers=headers)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertTrue(retry.json()["duplicate"])
        incomplete = self.client.post("/api/graphs/normalized/ingest/finalize", json={
            "assessment_id": assessment_id, "ecosystem": "npm", "expected_chunks": 4}, headers=headers)
        self.assertEqual(incomplete.status_code, 409, incomplete.text)

        finalized = self.client.post("/api/graphs/normalized/ingest/finalize", json={
            "assessment_id": assessment_id, "ecosystem": "npm", "expected_chunks": 3}, headers=headers)
        self.assertEqual(finalized.status_code, 200, finalized.text)
        self.assertEqual(finalized.json()["status"], "persisted")
        self.assertEqual(finalized.json()["nodes"], 2)
        completed = self.client.get(
            f"/api/graphs/normalized/ingest/status/{assessment_id}", headers=headers)
        self.assertEqual(completed.status_code, 200, completed.text)
        self.assertEqual(completed.json()["status"], "completed")
        self.assertEqual(completed.json()["graphs"]["npm"]["status"], "completed")
        self.assertEqual(completed.json()["graphs"]["npm"]["nodes"], 2)

        finalized_retry = self.client.post("/api/graphs/normalized/ingest/finalize", json={
            "assessment_id": assessment_id, "ecosystem": "npm", "expected_chunks": 3}, headers=headers)
        self.assertEqual(finalized_retry.status_code, 200, finalized_retry.text)
        self.assertTrue(finalized_retry.json()["duplicate"])

        listed = self.client.get(f"/api/assessments/{assessment_id}/normalized-graphs")
        self.assertEqual(listed.status_code, 200, listed.text)
        self.assertEqual(["npm"], [item["ecosystem"] for item in listed.json()["graphs"]])
        context = self.client.get(f"/api/assessments/{assessment_id}/dependency-context/pkg-1")
        self.assertEqual(context.status_code, 200, context.text)
        self.assertEqual("web", context.json()["module_associations"][0]["module_name"])
        self.assertEqual(["web", "left-pad"], [node["package_name"] for node in context.json()["module_associations"][0]["paths"][0]])

    def test_inventory_summary_endpoint_returns_counts_without_package_page(self):
        assessment_id = "inventory-summary-test"
        inventory = {
            "generation": {"engine": "test"},
            "summary": {"canonical_packages": 2},
            "canonical_packages": [{"package_id": "p1"}, {"package_id": "p2"}],
        }
        vulnerabilities = {
            "summary": {"query_status_counts": {"queried": 1, "identity_unresolved": 1},
                        "packages_with_matches": 0, "matched_package_advisory_pairs": 0,
                        "version_assessment_counts": {}},
            "semantics": {}, "findings": [], "package_query_outcomes": [],
            "unmatched_observations": [],
        }
        with dashboard_module.database() as conn:
            conn.execute(dashboard_module.text("""
                INSERT INTO assessment_inventory
                (assessment_id,source_commit,product,inventory_document,vulnerability_document)
                VALUES (:id,:commit,:product,:inventory,:vulnerabilities)
            """), {"id": assessment_id, "commit": "a" * 40, "product": "test",
                  "inventory": json.dumps(inventory), "vulnerabilities": json.dumps(vulnerabilities)})
        response = self.client.get(f"/api/assessments/{assessment_id}/inventory/summary")
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["package_total"], 2)
        self.assertEqual(payload["outcome_summary"]["no_matching_advisories"], 1)
        self.assertEqual(payload["outcome_summary"]["identity_unresolved"], 1)
        self.assertNotIn("packages", payload)
    def test_health_and_local_identity(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertIn("app;dur=", health.headers["server-timing"])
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
        self.assertNotIn("findings", dashboard)
        page = self.client.get("/api/findings?limit=10").json()
        machine = next(x for x in page["findings"] if x["advisory_id"] == "GHSA-MACHINE-0001")
        self.assertEqual(machine["latest_module_impact"]["status"], "resolved_dependency_match")
        self.assertNotIn("module_matches", machine["latest_module_impact"])
        detail = self.client.get(f"/api/findings/{machine['finding_id']}").json()
        self.assertEqual(detail["latest_module_impact"]["module_matches"][0]["module"],
                         "org.example:nifi-module:1.0")
        retry = self.client.post(url, json=envelope, headers=headers)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertTrue(retry.json()["duplicate"])
        changed = json.loads(json.dumps(envelope))
        changed["findings_document"]["findings"][0]["severity"] = "CRITICAL"
        conflict = self.client.post(url, json=changed, headers=headers)
        self.assertEqual(conflict.status_code, 409)

    def test_github_evidence_ingestion_uses_inventory_row_and_persists_idempotently(self):
        dashboard_module.EOSA_INGEST_TOKEN = "test-machine-token"
        headers = {"Authorization": "Bearer test-machine-token"}
        assessment_id = "evidence-ingestion-test"
        commit = "f" * 40
        with dashboard_module.database() as conn:
            conn.execute(dashboard_module.text("""
                INSERT INTO assessment_inventory
                (assessment_id,source_commit,product,inventory_document,vulnerability_document)
                VALUES (:id,:commit,:product,:inventory,:vulnerabilities)
            """), {"id": assessment_id, "commit": commit, "product": "Apache NiFi",
                  "inventory": json.dumps({"canonical_packages": []}),
                  "vulnerabilities": json.dumps({"findings": []})})
        payload = {
            "assessment_id": assessment_id, "source_commit": commit, "product": "Apache NiFi",
            "evidence_document": {
                "sbom": {"components": [{"name": "demo", "version": "1.0.0"}]},
                "reconciliation": {"summary": {}, "generation": {}},
                "normalisation": {"findings": []},
                "osv_advisory_evidence": {"package_results": []},
            },
        }
        from unittest.mock import patch
        # Evidence attachment must validate against the assessment inventory
        # row, not load and lock the potentially large legacy register JSON.
        with patch.object(dashboard_module, "read_state", side_effect=AssertionError("read_state must not be called")):
            response = self.client.post("/api/assessments/ingest/evidence/github",
                                        json=payload, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["status"], "evidence_attached")
            retry = self.client.post("/api/assessments/ingest/evidence/github",
                                     json=payload, headers=headers)
            self.assertEqual(retry.status_code, 200, retry.text)
            self.assertTrue(retry.json()["replaced_existing_evidence"])
        with dashboard_module.database() as conn:
            row = conn.execute(dashboard_module.text("""
                SELECT source_commit,evidence_document FROM assessment_evidence WHERE assessment_id=:id
            """), {"id": assessment_id}).first()
        self.assertEqual(row[0], commit)
        self.assertEqual(json.loads(row[1])["sbom"]["components"][0]["name"], "demo")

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
            normalized_chunk = self.client.post(
                "/api/graphs/normalized/ingest/chunk", content=b"{}", headers=headers)
            normalized_finalize = self.client.post(
                "/api/graphs/normalized/ingest/finalize", content=b"{}", headers=headers)
            backfill = self.client.post(
                "/api/graphs/normalized/ingest/backfill", content=b"{}", headers=headers)
            self.assertEqual(chunk.status_code, 400, chunk.text)
            self.assertEqual(finalize.status_code, 400, finalize.text)
            # Normalized graph server-to-server writes must bypass browser Origin
            # checks and reach route-level bearer-token/payload validation.
            self.assertEqual(normalized_chunk.status_code, 400, normalized_chunk.text)
            self.assertEqual(normalized_finalize.status_code, 400, normalized_finalize.text)
            # The asynchronous backfill trigger is also a machine-to-machine write.
            # It must bypass browser Origin checks but still enforce bearer auth.
            # SQLite test mode reaches the route and correctly reports that Job submission requires PostgreSQL.
            self.assertEqual(backfill.status_code, 503, backfill.text)
            self.assertIn("requires PostgreSQL", backfill.text)
            normalized_denied = self.client.post(
                "/api/graphs/normalized/ingest/chunk", content=b"{}",
                headers={"Content-Type": "application/json"})
            self.assertEqual(normalized_denied.status_code, 401, normalized_denied.text)
            backfill_denied = self.client.post(
                "/api/graphs/normalized/ingest/backfill", content=b"{}",
                headers={"Content-Type": "application/json"})
            self.assertEqual(backfill_denied.status_code, 401, backfill_denied.text)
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

    def test_github_ingestion_persists_canonical_inventory_and_osv_matches(self):
        dashboard_module.EOSA_INGEST_TOKEN = "test-machine-token"
        headers = {"Authorization": "Bearer test-machine-token"}
        assessment_id = "inventory-run-1"
        commit = "c" * 40
        finding = {
            "primary_advisory_id": "GHSA-INVENTORY-0001",
            "advisory_id": "GHSA-INVENTORY-0001",
            "advisory_ids": ["GHSA-INVENTORY-0001"],
            "ecosystem": "maven", "package_name": "demo-lib", "package_version": "1.2.0",
            "severity": "HIGH", "scanner_sources": ["osv-sbom"],
            "source_files": ["sbom.cdx.json"], "purl": "pkg:maven/org.example/demo-lib@1.2.0",
            "fixed_versions": ["1.2.1"], "affected_versions": ["1.2.0"],
        }
        inventory = {
            "schema_version": "1.0", "assessment_id": assessment_id, "source_commit": commit,
            "summary": {"canonical_packages": 1, "observations": 2, "module_associations": 1},
            "generation": {"engine": "eosa-canonical-inventory"},
            "canonical_packages": [{
                "package_id": "pkg-1", "purl": finding["purl"], "ecosystem": "maven",
                "name": "demo-lib", "version": "1.2.0",
            }],
            "package_observations": [{
                "observation_id": "obs-1", "package_id": "pkg-1", "source": "syft",
                "reconciliation_status": "matched",
            }],
            "package_module_associations": [{
                "package_id": "pkg-1", "module_selector": "nifi-api",
                "resolution_status": "selected",
            }],
        }
        vulnerability_assessment = {
            "schema_version": "1.0", "assessment_id": assessment_id, "source_commit": commit,
            "summary": {"matched_package_advisory_pairs": 1, "unmatched_osv_observations": 0},
            "semantics": {"applicability_status": "not_assessed"},
            "findings": [{**finding, "package_id": "pkg-1"}],
            "unmatched_observations": [],
        }
        payload = {
            "assessment_id": assessment_id, "source_commit": commit, "product": "Apache NiFi",
            "findings_document": {"findings": [finding]},
            "canonical_inventory_document": inventory,
            "vulnerability_assessment_document": vulnerability_assessment,
        }
        import gzip
        compressed = gzip.compress(json.dumps(payload).encode("utf-8"), mtime=0)
        compressed_headers = {**headers, "Content-Type": "application/json", "Content-Encoding": "gzip"}
        response = self.client.post("/api/assessments/ingest/github", data=compressed,
                                    headers=compressed_headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["canonical_packages"], 1)
        self.assertEqual(response.json()["vulnerability_matches"], 1)
        page = self.client.get(f"/api/assessments/{assessment_id}/inventory?limit=10")
        self.assertEqual(page.status_code, 200, page.text)
        body = page.json()
        self.assertEqual(body["package_total"], 1)
        self.assertEqual(body["packages"][0]["vulnerability_count"], 1)
        self.assertEqual(body["packages"][0]["module_associations"][0]["module_selector"], "nifi-api")
        self.assertEqual(body["semantics"]["applicability_status"], "not_assessed")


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
        self.assertNotIn("findings", dashboard)
        page = self.client.get("/api/findings?limit=1").json()
        self.assertEqual(page["total"], 1)
        finding_id = page["findings"][0]["finding_id"]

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
        queue = self.client.get("/api/remediation?limit=1").json()
        self.assertEqual(queue["total"], 1)
        self.assertEqual(len(queue["findings"]), 1)
        self.assertEqual(len(detail["decision_history"]), 1)
        self.assertEqual(detail["decision_history"][0]["reviewer"], "local-development")
        self.assertEqual(len(detail["remediation_history"]), 1)

        duplicate = self.client.post("/api/assessments/ingest", data={
            "assessment_id": "test-run-001", "source_commit": "abc123"
        }, files={"findings_file": ("vulnerability-findings.json",
            json.dumps({"findings": [finding]}), "application/json")})
        self.assertEqual(duplicate.status_code, 400)


    def test_graph_read_endpoints_return_module_data_and_pagination(self):
        graph = {
            "source_commit": "a" * 40,
            "module_results": [
                {"module": "org.example:one:1.0", "module_selector": "one",
                 "nodes": [{"coordinate": "org.example:one:1.0"}, {"coordinate": "org.example:two:1.0"}],
                 "edges": [{"from": "org.example:one:1.0", "to": "org.example:two:1.0"}]},
                {"module": "org.example:two:1.0", "module_selector": "two",
                 "nodes": [{"coordinate": "org.example:two:1.0"}], "edges": []},
            ],
        }
        with dashboard_module.database() as conn:
            conn.execute(dashboard_module.text("""
                INSERT INTO graph_snapshots
                (assessment_id,source_commit,product,schema_version,graph_document,node_count,edge_count,module_count)
                VALUES (:id,:commit,'Apache NiFi','test',:document,2,1,2)
            """), {"id": "graph-test-1", "commit": graph["source_commit"],
                  "document": json.dumps(graph)})
        page = self.client.get("/api/graphs/graph-test-1/modules?offset=0&limit=1")
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(page.json()["total"], 2)
        self.assertEqual(len(page.json()["modules"]), 1)
        self.assertEqual(page.json()["modules"][0]["module_selector"], "one")
        with dashboard_module.database() as conn:
            state = dashboard_module.read_state(conn)
            state["findings"]["finding-risk-one"] = {
                "finding_id": "finding-risk-one",
                "advisory_id": "GHSA-TEST-ONE",
                "package_name": "org.example:two",
                "package_version": "1.0",
                "disposition": "unreviewed",
                "remediation_status": "open",
                "observation_history": [{
                    "assessment_id": "graph-test-1", "severity": "HIGH",
                    "fixed_versions": ["1.1.0"], "scanner_sources": ["osv"]
                }],
                "module_impact_history": [{
                    "assessment_id": "graph-test-1",
                    "status": "resolved_dependency_match",
                    "applicability_status": "affected",
                    "module_matches": [
                        {"module_selector": "one", "dependency_coordinate": "org.example:two:1.0"},
                        {"module_selector": "two", "dependency_coordinate": "org.example:two:1.0"}
                    ]
                }]
            }
            dashboard_module.write_state(conn, state)
        risk = self.client.get("/api/graphs/graph-test-1/risk-index",
                               params={"selector": "one"})
        self.assertEqual(risk.status_code, 200, risk.text)
        self.assertEqual(risk.json()["selector"], "one")
        self.assertEqual(len(risk.json()["matches"]), 1)
        self.assertIn('["one","org.example:two:1.0"]', risk.json()["matches"])
        other_risk = self.client.get("/api/graphs/graph-test-1/risk-index",
                                     params={"selector": "two"})
        self.assertEqual(other_risk.status_code, 200, other_risk.text)
        self.assertEqual(len(other_risk.json()["matches"]), 1)
        detail = self.client.get("/api/graphs/graph-test-1/modules/detail?selector=one")
        self.assertEqual(detail.status_code, 200, detail.text)
        self.assertEqual(detail.json()["module"]["nodes"][0]["coordinate"], "org.example:one:1.0")
        paths = self.client.get("/api/graphs/graph-test-1/paths", params={
            "selector": "one", "source": "org.example:one:1.0", "target": "org.example:two:1.0"
        })
        self.assertEqual(paths.status_code, 200, paths.text)
        self.assertEqual(paths.json()["paths"], [["org.example:one:1.0", "org.example:two:1.0"]])


    def test_graph_chunk_finalize_publishes_only_complete_snapshot(self):
        dashboard_module.EOSA_INGEST_TOKEN = "test-machine-token"
        headers = {"Authorization": "Bearer test-machine-token"}
        assessment_id = "graph-finalize-test"
        source_commit = "b" * 40
        metadata = {
            "source_commit": source_commit,
            "schema_version": "1.4-reactor-transitive-batched-occurrences",
            "collection_status": "complete",
            "modules_discovered": 1,
            "modules_selected": 1,
            "modules_resolved": 1,
            "modules_failed": 0,
            "integrity_errors": [],
        }
        module = {
            "module": "org.example:demo:1.0",
            "module_selector": "demo",
            "nodes": [{"coordinate": "org.example:demo:1.0"}],
            "edges": [],
        }
        staged = self.client.post("/api/graphs/ingest/github/chunk", headers=headers, json={
            "assessment_id": assessment_id,
            "source_commit": source_commit,
            "product": "Apache NiFi",
            "chunk_index": 0,
            "total_chunks": 1,
            "graph_metadata": metadata,
            "module_results": [module],
            "nodes": module["nodes"],
            "edges": [],
        })
        self.assertEqual(staged.status_code, 200, staged.text)
        self.assertEqual(staged.json()["status"], "staged")
        before_finalize = self.client.get("/api/graphs").json()["graphs"]
        self.assertNotIn(assessment_id, [item["assessment_id"] for item in before_finalize])

        finalized = self.client.post("/api/graphs/ingest/github/finalize", headers=headers,
                                     json={"assessment_id": assessment_id, "expected_modules": 1})
        self.assertEqual(finalized.status_code, 200, finalized.text)
        self.assertEqual(finalized.json()["status"], "persisted")
        listed = self.client.get("/api/graphs").json()["graphs"]
        self.assertIn(assessment_id, [item["assessment_id"] for item in listed])
        detail = self.client.get(
            f"/api/graphs/{assessment_id}/modules/detail", params={"selector": "demo"})
        self.assertEqual(detail.status_code, 200, detail.text)
        self.assertEqual(detail.json()["module"]["module"], module["module"])
        with dashboard_module.database() as conn:
            remaining = conn.execute(dashboard_module.text(
                "SELECT COUNT(*) FROM graph_upload_chunks WHERE assessment_id=:id"),
                {"id": assessment_id}).scalar_one()
        self.assertEqual(remaining, 0)

        # Replaying the exact finalized chunk and finalize request is a success.
        retry_chunk = self.client.post("/api/graphs/ingest/github/chunk", headers=headers, json={
            "assessment_id": assessment_id, "source_commit": source_commit,
            "product": "Apache NiFi", "chunk_index": 0, "total_chunks": 1,
            "graph_metadata": metadata, "module_results": [module],
            "nodes": module["nodes"], "edges": [],
        })
        self.assertEqual(retry_chunk.status_code, 200, retry_chunk.text)
        self.assertTrue(retry_chunk.json()["duplicate"])
        self.assertEqual(retry_chunk.json()["status"], "already_finalized")
        retry_finalize = self.client.post("/api/graphs/ingest/github/finalize", headers=headers,
                                          json={"assessment_id": assessment_id, "expected_modules": 1})
        self.assertEqual(retry_finalize.status_code, 200, retry_finalize.text)
        self.assertTrue(retry_finalize.json()["duplicate"])
        self.assertEqual(retry_finalize.json()["status"], "already_finalized")

        # Same assessment identity with different graph content must remain a conflict.
        changed_module = {**module, "nodes": [{"coordinate": "org.example:changed:1.0"}]}
        conflict = self.client.post("/api/graphs/ingest/github/chunk", headers=headers, json={
            "assessment_id": assessment_id, "source_commit": source_commit,
            "product": "Apache NiFi", "chunk_index": 0, "total_chunks": 1,
            "graph_metadata": metadata, "module_results": [changed_module],
            "nodes": changed_module["nodes"], "edges": [],
        })
        self.assertEqual(conflict.status_code, 409, conflict.text)


    def test_assessment_chunk_finalizer_streams_chunks_and_preserves_retryability(self):
        dashboard_module.EOSA_INGEST_TOKEN = "test-machine-token"
        headers = {"Authorization": "Bearer test-machine-token"}
        assessment_id = "assessment-finalizer-stream-test"
        source_commit = "d" * 40
        metadata = {
            "inventory_metadata": {"schema_version": "1.0", "summary": {"canonical_packages": 1}},
            "assessment_metadata": {"schema_version": "1.0", "summary": {"matched_package_advisory_pairs": 1}},
            "source_provenance": {
                "source_repository": "mountaingoat-oss/nifi",
                "source_ref": "eosa/remediation/test",
                "source_ref_type": "branch",
                "source_branch": "eosa/remediation/test",
            },
        }
        package = {"package_id": "pkg-1", "name": "demo", "version": "1.0.0",
                   "purl": "pkg:maven/org.example/demo@1.0.0", "ecosystem": "maven"}
        finding = {
            "package_id": "pkg-1", "primary_advisory_id": "GHSA-STREAM-0001",
            "advisory_id": "GHSA-STREAM-0001", "advisory_ids": ["GHSA-STREAM-0001"],
            "ecosystem": "maven", "package_name": "org.example:demo",
            "package_version": "1.0.0", "severity": "HIGH",
            "scanner_sources": ["osv"], "source_files": ["pom.xml"],
            "purl": package["purl"], "fixed_versions": [],
        }
        records = [
            {"canonical_packages": [package], "package_observations": [
                {"observation_id": "obs-1", "package_id": "pkg-1", "source": "syft"}],
             "package_module_associations": [], "findings": [],
             "package_query_outcomes": [], "unmatched_observations": []},
            {"canonical_packages": [], "package_observations": [],
             "package_module_associations": [{"package_id": "pkg-1", "module_selector": "demo"}],
             "findings": [finding],
             "package_query_outcomes": [{"package_id": "pkg-1", "query_status": "queried"}],
             "unmatched_observations": [{"observation_id": "unmatched-1", "reason": "no_match"}]},
        ]
        for index, part in enumerate(records):
            response = self.client.post("/api/assessments/ingest/github/chunk", headers=headers, json={
                "assessment_id": assessment_id, "source_commit": source_commit,
                "product": "Apache NiFi", "chunk_index": index, "total_chunks": 2,
                "metadata": metadata, "records": part,
            })
            self.assertEqual(response.status_code, 200, response.text)

        incomplete = self.client.post("/api/assessments/ingest/github/finalize", headers=headers,
                                      json={"assessment_id": assessment_id, "expected_chunks": 3,
                                            "expected_packages": 1, "expected_outcomes": 1})
        self.assertEqual(incomplete.status_code, 409, incomplete.text)
        with dashboard_module.database() as conn:
            retained = conn.execute(dashboard_module.text(
                "SELECT COUNT(*) FROM assessment_upload_chunks WHERE assessment_id=:id"),
                {"id": assessment_id}).scalar_one()
        self.assertEqual(retained, 2)

        finalized = self.client.post("/api/assessments/ingest/github/finalize", headers=headers,
                                     json={"assessment_id": assessment_id, "expected_chunks": 2,
                                           "expected_packages": 1, "expected_outcomes": 1})
        self.assertEqual(finalized.status_code, 200, finalized.text)
        self.assertEqual(finalized.json()["status"], "ingested")
        self.assertEqual(finalized.json()["canonical_packages"], 1)
        self.assertEqual(finalized.json()["query_outcomes"], 1)
        history = self.client.get("/api/assessments").json()["assessments"]
        assessment_record = next(item for item in history if item["assessment_id"] == assessment_id)
        self.assertEqual(assessment_record["source_repository"], "mountaingoat-oss/nifi")
        self.assertEqual(assessment_record["source_ref_type"], "branch")
        self.assertEqual(assessment_record["source_branch"], "eosa/remediation/test")
        self.assertEqual(assessment_record["source_commit"], source_commit)
        page = self.client.get(f"/api/assessments/{assessment_id}/inventory?limit=10")
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(page.json()["package_total"], 1)
        self.assertEqual(page.json()["packages"][0]["module_associations"][0]["module_selector"], "demo")
        duplicate = self.client.post("/api/assessments/ingest/github/finalize", headers=headers,
                                     json={"assessment_id": assessment_id, "expected_chunks": 2,
                                           "expected_packages": 1, "expected_outcomes": 1})
        self.assertEqual(duplicate.status_code, 200, duplicate.text)
        self.assertEqual(duplicate.json()["status"], "already_ingested")
        self.assertTrue(duplicate.json()["duplicate"])
        with dashboard_module.database() as conn:
            remaining = conn.execute(dashboard_module.text(
                "SELECT COUNT(*) FROM assessment_upload_chunks WHERE assessment_id=:id"),
                {"id": assessment_id}).scalar_one()
        self.assertEqual(remaining, 0)

    def test_compatibility_claim_uses_captured_job_metadata(self):
        assessment_id = "compatibility-claim-metadata-test"
        package = {"package_id": "pkg-1", "name": "demo", "version": "1.0.0",
                   "ecosystem": "npm", "purl": "pkg:npm/demo@1.0.0"}
        commit = "b" * 40
        graph = {"source_repository": "mountaingoat-oss/nifi"}
        with dashboard_module.database() as conn:
            conn.execute(dashboard_module.text("""
                INSERT INTO assessment_inventory
                (assessment_id,source_commit,product,inventory_document,vulnerability_document)
                VALUES (:id,:commit,:product,:inventory,:vulnerabilities)
            """), {"id": assessment_id, "commit": commit, "product": "test",
                  "inventory": json.dumps({"canonical_packages": [package]}),
                  "vulnerabilities": json.dumps({"findings": []})})
            conn.execute(dashboard_module.text("""
                INSERT INTO assessment_evidence
                (assessment_id,source_commit,product,evidence_document)
                VALUES (:id,:commit,:product,:document)
            """), {"id": assessment_id, "commit": commit, "product": "test",
                  "document": json.dumps({"sbom": {}, "reconciliation": {}, "normalisation": {}})})
            conn.execute(dashboard_module.text("""
                INSERT INTO normalized_graph_snapshots
                (assessment_id,ecosystem,source_commit,product,graph_document,module_count,node_count,edge_count)
                VALUES (:id,'npm',:commit,'test',:graph,0,0,0)
            """), {"id": assessment_id, "commit": commit, "graph": json.dumps(graph)})

        # This API test verifies job capture and the legacy claim contract. The
        # central GitHub Actions dispatch is an external side effect and is
        # covered independently by test_compatibility_github_actions.py.
        # This test covers immutable job capture and the legacy claim contract,
        # not dependency-graph projection. Supply a minimal valid selected-module
        # projection so production validation remains strict.
        selected_context = {
            "schema": "eosa.selected-module-remediation-context.v1",
            "assessment_id": assessment_id, "package_id": "pkg-1",
            "purl": package["purl"], "module_associations": [],
            "selected_paths": [{"module_path": "demo", "nodes": [{"purl": package["purl"]}]}],
            "associated_occurrences": [{"module_path": "demo", "resolution_status": "selected"}],
            "baseline_graphs": {"demo": {"components": [], "source_commit": commit}},
            "path_enumeration": {"complete": True, "truncated": False,
                                 "missing_occurrences": 0, "occurrences_seen": 1},
            "scope": {"mode": "selected_modules_only", "selected_module_paths": ["demo"],
                      "worker_may_edit_only_selected_modules": True},
            "graph_sources": [],
        }
        with patch.object(dashboard_module, "_selected_module_worker_context",
                          return_value=selected_context), \
             patch.object(dashboard_module, "dispatch_compatibility_workflow",
                          return_value={"provider": "github_actions",
                                        "dispatch_accepted": True}):
            created = self.client.post(
                f"/api/assessments/{assessment_id}/packages/pkg-1/compatibility",
                json={"candidate_version": "1.2.0"})
        self.assertEqual(created.status_code, 200, created.text)

        # Workflow registration must use the immutable context captured at job
        # creation; it must not need to re-read the source inventory or graph.
        with dashboard_module.database() as conn:
            conn.execute(dashboard_module.text(
                "DELETE FROM assessment_inventory WHERE assessment_id=:id"),
                {"id": assessment_id})
            conn.execute(dashboard_module.text(
                "DELETE FROM normalized_graph_snapshots WHERE assessment_id=:id"),
                {"id": assessment_id})

        dashboard_module.EOSA_WORKFLOW_CALLBACK_TOKEN = "test-workflow-callback-token"
        with patch.dict(os.environ, {
            "EOSA_GITHUB_ACTIONS_REPOSITORY": "mountaingoat-oss/enterprise-open-source-assurance"
        }):
            registered = self.client.post(
                f"/api/internal/compatibility/jobs/{created.json()['job_id']}/workflow-start",
                json={
                    "run_id": "123456",
                    "run_attempt": "1",
                    "run_url": "https://github.com/mountaingoat-oss/enterprise-open-source-assurance/actions/runs/123456",
                },
                headers={"Authorization": "Bearer test-workflow-callback-token"})
        self.assertEqual(registered.status_code, 200, registered.text)
        job = registered.json()["job"]
        self.assertEqual(job["package"], package)
        self.assertEqual(job["source_repository"], "mountaingoat-oss/nifi")
        self.assertEqual(job["candidate_version"], "1.2.0")
        self.assertTrue(job["worker_token"])
        status = self.client.get(f"/api/compatibility/jobs/{created.json()['job_id']}")
        self.assertEqual(status.json()["status"], "running")


    def test_dependency_search_and_occurrence_paths_cover_entire_module(self):
        assessment_id = "dependency-explorer-test"
        root = "org.example:root:jar:1.0"
        parent = "org.example:wrapper:jar:2.0:compile"
        target = "org.example:rare-artifact:jar:3.0:compile"
        nodes = [{"coordinate": root}, {"coordinate": parent}]
        nodes.extend({"coordinate": f"org.example:package-{i}:jar:1.0:compile"} for i in range(120))
        nodes.append({"coordinate": target, "package_name": "rare-artifact",
                      "version": "3.0", "purl": "pkg:maven/org.example/rare-artifact@3.0"})
        edges = [{"edge_id": "e-root-parent", "from": root, "to": parent,
                  "resolution_status": "selected", "scope": "compile"}]
        edges.extend({"edge_id": f"e-{i}", "from": root, "to": f"org.example:package-{i}:jar:1.0:compile",
                      "resolution_status": "selected"} for i in range(120))
        edges.extend([
            {"edge_id": "e-target-selected", "from": parent, "to": target,
             "resolution_status": "selected", "occurrence_index": 120},
            {"edge_id": "e-target-omitted", "from": parent, "to": target,
             "resolution_status": "omitted", "omission_reason": "conflict: 3.1",
             "scope": "compile", "occurrence_index": 121},
        ])
        graph = {
            "source_commit": "c" * 40,
            "module_results": [{
                "module": "org.example:demo:1.0", "module_selector": "demo",
                "nodes": nodes, "edges": edges,
            }],
        }
        with dashboard_module.database() as conn:
            conn.execute(dashboard_module.text("""
                INSERT INTO graph_snapshots
                (assessment_id,source_commit,product,schema_version,graph_document,node_count,edge_count,module_count)
                VALUES (:id,:commit,'Apache NiFi','test',:document,:nodes,:edges,1)
            """), {"id": assessment_id, "commit": graph["source_commit"],
                  "document": json.dumps(graph), "nodes": len(nodes), "edges": len(edges)})

        search = self.client.get(f"/api/graphs/{assessment_id}/dependencies",
                                 params={"selector": "demo", "q": "rare-artifact"})
        self.assertEqual(search.status_code, 200, search.text)
        self.assertEqual(search.json()["total"], 1)
        self.assertEqual(search.json()["dependencies"][0]["coordinate"], target)
        self.assertEqual(search.json()["dependencies"][0]["occurrence_count"], 2)
        self.assertEqual(search.json()["dependencies"][0]["omitted_occurrences"], 1)

        paths = self.client.get(f"/api/graphs/{assessment_id}/dependency-paths",
                                params={"selector": "demo", "coordinate": target})
        self.assertEqual(paths.status_code, 200, paths.text)
        self.assertEqual(len(paths.json()["occurrences"]), 2)
        self.assertEqual({item["resolution_status"] for item in paths.json()["occurrences"]},
                         {"selected", "omitted"})
        selected_occurrence = next(item for item in paths.json()["occurrences"]
                                   if item["resolution_status"] == "selected")
        self.assertEqual(selected_occurrence["scope"], "compile")
        omitted = next(item for item in paths.json()["occurrences"]
                       if item["resolution_status"] == "omitted")
        self.assertEqual(omitted["omission_reason"], "conflict: 3.1")
        self.assertIn([root, parent, target], omitted["paths"])

        # Remediation must consume the same occurrence/path resolver as Graph Explorer.
        associations = [
            {"module_selector": "demo", "record": {
                "ecosystem": "maven", "module_selector": "demo",
                "occurrence_index": 120, "resolution_status": "selected",
            }},
            {"module_selector": "demo", "record": {
                "ecosystem": "maven", "module_selector": "demo",
                "occurrence_index": 121, "resolution_status": "omitted",
                "omission_reason": "conflict: 3.1",
            }},
        ]
        with dashboard_module.database() as conn:
            context = dashboard_module._build_graph_explorer_dependency_context(
                assessment_id, "pkg-rare", "pkg:maven/org.example/rare-artifact@3.0",
                associations, graph["source_commit"], conn,
            )
        self.assertTrue(context["path_enumeration"]["complete"])
        self.assertEqual(
            {item["resolution_status"] for item in context["associated_occurrences"]},
            {"selected", "omitted"},
        )
        self.assertEqual(len(context["selected_paths"]), 1)
        self.assertEqual(
            next(item for item in context["associated_occurrences"]
                 if item["resolution_status"] == "omitted")["omission_reason"],
            "conflict: 3.1",
        )

        beyond_first_hundred = self.client.get(
            f"/api/graphs/{assessment_id}/dependencies",
            params={"selector": "demo", "q": "rare-artifact", "offset": 0, "limit": 10})
        self.assertEqual(beyond_first_hundred.status_code, 200)
        self.assertEqual(beyond_first_hundred.json()["dependencies"][0]["coordinate"], target)

    def test_dependency_search_validates_query_and_module(self):
        response = self.client.get("/api/graphs/missing/dependencies",
                                   params={"selector": "demo", "q": "x"})
        self.assertEqual(response.status_code, 400)
        missing = self.client.get("/api/graphs/missing/dependencies",
                                  params={"selector": "demo", "q": "valid-query"})
        self.assertEqual(missing.status_code, 404)

    def test_assessment_history_lists_snapshots_and_evidence_availability(self):
        state = dashboard_module.new_register("Apache NiFi")
        dashboard_module.ingest_observations(state, {"findings": [{
            "primary_advisory_id": "GHSA-HISTORY-0001", "ecosystem": "Maven",
            "package_name": "org.example:history-lib", "package_version": "1.0.0",
            "severity": "HIGH",
        }]}, "history-assessment-1", "a" * 40)
        with dashboard_module.database() as conn:
            dashboard_module.write_state(conn, state)
        response = self.client.get("/api/assessments")
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["total"], 1)
        self.assertEqual(payload["assessments"][0]["assessment_id"], "history-assessment-1")
        self.assertFalse(payload["assessments"][0]["has_inventory"])
        self.assertFalse(payload["assessments"][0]["has_evidence"])

    def test_assessment_comparison_separates_version_changes_and_absence(self):
        state = dashboard_module.new_register("Apache NiFi")
        dashboard_module.ingest_observations(state, {"findings": [
            {"primary_advisory_id": "GHSA-COMPARE-0001", "ecosystem": "Maven",
             "package_name": "org.example:compare-lib", "package_version": "1.0.0",
             "severity": "HIGH"},
        ]}, "compare-baseline", "a" * 40)
        dashboard_module.ingest_observations(state, {"findings": [
            {"primary_advisory_id": "GHSA-COMPARE-0001", "ecosystem": "Maven",
             "package_name": "org.example:compare-lib", "package_version": "2.0.0",
             "severity": "HIGH"},
            {"primary_advisory_id": "GHSA-COMPARE-0002", "ecosystem": "Maven",
             "package_name": "org.example:new-lib", "package_version": "1.0.0",
             "severity": "MODERATE"},
        ]}, "compare-candidate", "b" * 40)
        with dashboard_module.database() as conn:
            dashboard_module.write_state(conn, state)
        response = self.client.get("/api/assessments/compare", params={
            "baseline": "compare-baseline", "candidate": "compare-candidate"})
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["counts"]["new"], 1)
        self.assertEqual(payload["counts"]["version_changes"], 1)
        self.assertEqual(payload["counts"]["no_longer_observed"], 0)
        self.assertFalse(payload["comparison_safe_for_verification"])
        self.assertIn("scanner observations only", payload["verification_warning"])

    def test_assessment_comparison_classifies_omitted_candidate_packages_separately(self):
        state = dashboard_module.new_register("Apache NiFi")
        dashboard_module.ingest_observations(state, {"findings": [{
            "primary_advisory_id": "GHSA-OMITTED-0001", "ecosystem": "Maven",
            "package_name": "org.example:omitted-lib", "package_version": "1.0.0",
            "purl": "pkg:maven/org.example/omitted-lib@1.0.0", "severity": "HIGH",
        }]}, "omitted-baseline", "a" * 40)
        baseline_finding = next(iter(state["findings"].values()))
        package_purl = baseline_finding["observation_history"][-1].get("purl")
        dashboard_module.ingest_observations(
            state, {"findings": []}, "omitted-candidate", "b" * 40)
        with dashboard_module.database() as conn:
            dashboard_module.write_state(conn, state)
            conn.execute(dashboard_module.text("""
                INSERT INTO assessment_inventory
                    (assessment_id, source_commit, product, inventory_document, vulnerability_document)
                VALUES (:id, :commit, :product, :inventory, :vulnerabilities)
            """), {
                "id": "omitted-candidate", "commit": "b" * 40, "product": "Apache NiFi",
                "inventory": json.dumps({"canonical_packages": [{
                    "package_id": "pkg-omitted-1", "purl": package_purl,
                    "dependency_presence": "omitted_only", "exposure_status": "omitted_dependency",
                    "omitted_modules": ["nifi-omitted-module"],
                }]}),
                "vulnerabilities": json.dumps({"package_query_outcomes": [{
                    "package_id": "pkg-omitted-1", "query_status": "omitted_dependency",
                    "query_reason": "Only omitted Maven occurrences remain.",
                }]}),
            })
        response = self.client.get("/api/assessments/compare", params={
            "baseline": "omitted-baseline", "candidate": "omitted-candidate"})
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["counts"]["omitted_in_candidate"], 1)
        self.assertEqual(payload["counts"]["no_longer_observed"], 0)
        self.assertEqual(payload["omitted_findings"][0]["candidate_exposure_status"], "omitted_dependency")
        self.assertEqual(payload["omitted_findings"][0]["candidate_omitted_modules"], ["nifi-omitted-module"])

    def test_assessment_comparison_rejects_unknown_or_identical_assessments(self):
        same = self.client.get("/api/assessments/compare", params={
            "baseline": "missing", "candidate": "missing"})
        self.assertEqual(same.status_code, 400)
        unknown = self.client.get("/api/assessments/compare", params={
            "baseline": "missing-a", "candidate": "missing-b"})
        self.assertEqual(unknown.status_code, 404)

if __name__ == "__main__":
    unittest.main()
