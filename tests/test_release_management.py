from contextlib import contextmanager
import hashlib
import json

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from dashboard.release_management import build_release_router


def make_client(tmp_path, integration_error=None):
    engine = create_engine(f"sqlite:///{tmp_path / 'release-test.sqlite3'}")
    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE finding_records (
                finding_id VARCHAR(128) PRIMARY KEY, document JSON,
                severity VARCHAR(20) NOT NULL DEFAULT '', disposition VARCHAR(40) NOT NULL DEFAULT '',
                remediation_status VARCHAR(40) NOT NULL DEFAULT '', impact_status VARCHAR(80) NOT NULL DEFAULT '',
                latest_observation_status VARCHAR(80) NOT NULL DEFAULT '', package_name TEXT NOT NULL DEFAULT '',
                advisory_id TEXT NOT NULL DEFAULT '', package_version TEXT NOT NULL DEFAULT ''
            )
        """))
        conn.execute(text("""
            INSERT INTO finding_records(finding_id,document,severity,package_name,advisory_id,package_version)
            VALUES('finding-1','{}','HIGH','reactor-core','GHSA-example','3.7.18')
        """))
        conn.execute(text("""
            INSERT INTO finding_records(finding_id,document,severity,package_name,advisory_id,package_version)
            VALUES('finding-2','{}','MEDIUM','reactor-core','GHSA-example-2','3.7.18')
        """))
        conn.execute(text("""
            CREATE TABLE compatibility_jobs (
                job_id VARCHAR(36) PRIMARY KEY, candidate_version VARCHAR(200),
                source_commit VARCHAR(64), status VARCHAR(40), result_document TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """))
        patch = "diff --git a/pom.xml b/pom.xml\\n"
        result = {
            "status": "passed",
            "checks": {name: {"status": "passed"} for name in (
                "advisory_eligibility", "ownership", "execution_integrity",
                "dependency_resolution", "dependency_conflicts", "build", "unit_tests"
            )},
            "source_repository": "mountaingoat-oss/nifi",
            "package": {"name": "reactor-core"},
            # Canonical remediation evidence may consolidate several advisory IDs
            # under one primary advisory record; release matching must retain all of them.
            "advisory_evidence": [{
                "advisory_id": "GHSA-example",
                "advisory_ids": ["GHSA-example", "GHSA-example-2"],
            }],
            "remediation_patch": "diff --git a/pom.xml b/pom.xml\n",
            "remediation_patch_sha256": hashlib.sha256("diff --git a/pom.xml b/pom.xml\\n".encode("utf-8")).hexdigest(),
        }
        conn.execute(text("""INSERT INTO compatibility_jobs
            (job_id,candidate_version,source_commit,status,result_document)
            VALUES(:job,'3.8.7',:commit,'passed',:document)"""),
            {"job": "11111111-1111-4111-8111-111111111111",
             "commit": "052c642584c4762ef88ea272d8fbafab3f61fabe",
             "document": json.dumps(result)})

    @contextmanager
    def database():
        with engine.begin() as conn:
            yield conn

    def create_branch(repository, branch, commit):
        return {"branch": branch, "sha": commit,
                "url": f"https://github.com/{repository}/tree/{branch}", "created": True}

    def integrate(repository, branch, expected_head, patch, digest, candidate, assignment_id):
        if integration_error:
            raise RuntimeError(integration_error)
        return {"status": "integrated", "integrated_commit_sha": "a" * 40,
                "url": f"https://github.com/{repository}/commit/" + "a" * 40,
                "changed_paths": ["pom.xml"]}

    app = FastAPI()
    app.include_router(build_release_router(database, lambda: "reviewer@example.com",
                                             create_branch, integrate))
    return TestClient(app)


def create_release(client):
    response = client.post("/api/releases", json={
        "name": "NiFi Release 1", "product": "Apache NiFi",
        "repository": "mountaingoat-oss/nifi", "target_branch": "eosa/release-1",
        "base_commit": "052c642584c4762ef88ea272d8fbafab3f61fabe",
        "description": "Cumulative remediation release",
    })
    assert response.status_code == 201
    return response.json()["release"]


def test_release_create_and_list(tmp_path):
    client = make_client(tmp_path)
    release = create_release(client)
    assert release["target_branch"] == "eosa/release-1"
    listed = client.get("/api/releases").json()["releases"]
    assert len(listed) == 1
    assert listed[0]["assignment_count"] == 0


def test_only_passed_compatibility_job_can_integrate(tmp_path):
    client = make_client(tmp_path)
    release = create_release(client)
    jobs = client.get("/api/releases/validated-compatibility-jobs?finding_id=finding-1")
    assert jobs.status_code == 200
    assert jobs.json()["jobs"][0]["candidate_version"] == "3.8.7"
    packages = client.get("/api/releases/remediation-packages").json()["packages"]
    reactor = next(item for item in packages if item["package_name"] == "reactor-core")
    assert reactor["advisory_count"] == 2
    assert {item["advisory_id"] for item in reactor["advisories"]} == {"GHSA-example", "GHSA-example-2"}
    assigned = client.post(f"/api/releases/{release['release_id']}/assignments", json={
        "finding_id": "finding-1",
        "compatibility_job_id": "11111111-1111-4111-8111-111111111111",
        "candidate_version": "3.8.7",
        "rationale": "Validated candidate",
    })
    assert assigned.status_code == 201
    assert assigned.json()["status"] == "integrated"
    assert assigned.json()["integrated_commit_sha"] == "a" * 40
    detail = client.get(f"/api/releases/{release['release_id']}").json()
    assert detail["assignments"][0]["status"] == "integrated"
    assert detail["assignments"][0]["candidate_version"] == "3.8.7"


def test_passed_with_warnings_is_eligible_when_all_required_checks_pass(tmp_path):
    client = make_client(tmp_path)
    release = create_release(client)
    # Optional integration/API checks may be skipped; required checks must remain passed.
    # Update both persisted job status and result document to the warning-bearing terminal state.
    from sqlalchemy import create_engine
    engine = create_engine(f"sqlite:///{tmp_path / 'release-test.sqlite3'}")
    with engine.begin() as conn:
        row = conn.execute(text("SELECT result_document FROM compatibility_jobs WHERE job_id=:id"),
                           {"id": "11111111-1111-4111-8111-111111111111"}).scalar()
        result = json.loads(row)
        result["status"] = "passed_with_warnings"
        result["warnings"] = ["integration_tests", "api_compatibility"]
        conn.execute(text("UPDATE compatibility_jobs SET status='passed_with_warnings',result_document=:doc WHERE job_id=:id"),
                     {"doc": json.dumps(result), "id": "11111111-1111-4111-8111-111111111111"})
    jobs = client.get("/api/releases/validated-compatibility-jobs?finding_id=finding-1")
    assert jobs.status_code == 200
    assert jobs.json()["jobs"][0]["status"] == "passed_with_warnings"
    assert jobs.json()["jobs"][0]["warnings"] == ["integration_tests", "api_compatibility"]
    assigned = client.post(f"/api/releases/{release['release_id']}/assignments", json={
        "finding_id": "finding-1",
        "compatibility_job_id": "11111111-1111-4111-8111-111111111111",
        "candidate_version": "3.8.7",
        "rationale": "Required checks passed; optional checks not run",
    })
    assert assigned.status_code == 201
    assert assigned.json()["status"] == "integrated"


def test_passed_with_warnings_is_rejected_if_required_check_did_not_pass(tmp_path):
    client = make_client(tmp_path)
    release = create_release(client)
    from sqlalchemy import create_engine
    engine = create_engine(f"sqlite:///{tmp_path / 'release-test.sqlite3'}")
    with engine.begin() as conn:
        row = conn.execute(text("SELECT result_document FROM compatibility_jobs WHERE job_id=:id"),
                           {"id": "11111111-1111-4111-8111-111111111111"}).scalar()
        result = json.loads(row)
        result["status"] = "passed_with_warnings"
        result["checks"]["unit_tests"]["status"] = "not_run"
        conn.execute(text("UPDATE compatibility_jobs SET status='passed_with_warnings',result_document=:doc WHERE job_id=:id"),
                     {"doc": json.dumps(result), "id": "11111111-1111-4111-8111-111111111111"})
    jobs = client.get("/api/releases/validated-compatibility-jobs?finding_id=finding-1")
    assert jobs.status_code == 200
    assert jobs.json()["jobs"] == []
    assigned = client.post(f"/api/releases/{release['release_id']}/assignments", json={
        "finding_id": "finding-1",
        "compatibility_job_id": "11111111-1111-4111-8111-111111111111",
        "candidate_version": "3.8.7",
    })
    assert assigned.status_code == 409
    assert "unit_tests" in assigned.json()["detail"]


def test_integration_failure_is_recorded_and_not_marked_integrated(tmp_path):
    client = make_client(tmp_path, integration_error="Release branch moved")
    release = create_release(client)
    response = client.post(f"/api/releases/{release['release_id']}/assignments", json={
        "finding_id": "finding-1",
        "compatibility_job_id": "11111111-1111-4111-8111-111111111111",
        "candidate_version": "3.8.7",
    })
    assert response.status_code == 409
    detail = client.get(f"/api/releases/{release['release_id']}").json()
    assert detail["assignments"][0]["status"] == "failed"
    assert "Release branch moved" in detail["assignments"][0]["integration_error"]


def test_duplicate_repository_branch_is_rejected(tmp_path):
    client = make_client(tmp_path)
    payload = {
        "name": "NiFi Release 1", "product": "Apache NiFi",
        "repository": "mountaingoat-oss/nifi", "target_branch": "eosa/release-1",
        "base_commit": "052c642584c4762ef88ea272d8fbafab3f61fabe",
    }
    assert client.post("/api/releases", json=payload).status_code == 201
    assert client.post("/api/releases", json={**payload, "name": "Another name"}).status_code == 409

def test_mixed_case_advisory_ids_match_in_selector_and_assignment(tmp_path):
    client = make_client(tmp_path)
    release = create_release(client)
    # Database findings may retain lowercase IDs while validation evidence is uppercase.
    from sqlalchemy import create_engine
    engine = create_engine(f"sqlite:///{tmp_path / 'release-test.sqlite3'}")
    with engine.begin() as conn:
        conn.execute(text("UPDATE finding_records SET advisory_id=lower(advisory_id)"))

    jobs = client.get("/api/releases/validated-compatibility-jobs?finding_id=finding-1")
    assert jobs.status_code == 200
    assert len(jobs.json()["jobs"]) == 1
    assert jobs.json()["jobs"][0]["job_id"] == "11111111-1111-4111-8111-111111111111"

    assigned = client.post(f"/api/releases/{release['release_id']}/assignments", json={
        "finding_id": "finding-1",
        "compatibility_job_id": "11111111-1111-4111-8111-111111111111",
        "candidate_version": "3.8.7",
        "rationale": "Advisory IDs are case-insensitive identifiers",
    })
    assert assigned.status_code == 201
    assert assigned.json()["status"] == "integrated"

def test_release_branch_migration_preserves_release_and_uses_latest_integrated_commit(tmp_path):
    client = make_client(tmp_path)
    release = create_release(client)
    assigned = client.post(f"/api/releases/{release['release_id']}/assignments", json={
        "finding_id": "finding-1",
        "compatibility_job_id": "11111111-1111-4111-8111-111111111111",
        "candidate_version": "3.8.7",
    })
    assert assigned.status_code == 201

    response = client.put(f"/api/releases/{release['release_id']}/branch", json={
        "target_branch": "eosa/release/2.14.0/eosa-001",
    })
    assert response.status_code == 200
    body = response.json()
    assert body["previous_branch"] == "eosa/release-1"
    assert body["target_branch"] == "eosa/release/2.14.0/eosa-001"
    assert body["source_commit"] == "a" * 40
    assert body["changed"] is True

    detail = client.get(f"/api/releases/{release['release_id']}").json()
    assert detail["release"]["target_branch"] == "eosa/release/2.14.0/eosa-001"
    assert detail["assignments"][0]["status"] == "integrated"
    assert detail["assignments"][0]["integrated_commit_sha"] == "a" * 40


def test_release_branch_migration_rejects_nonstandard_name(tmp_path):
    client = make_client(tmp_path)
    release = create_release(client)
    response = client.put(f"/api/releases/{release['release_id']}/branch", json={
        "target_branch": "release-2",
    })
    assert response.status_code == 422




def test_package_assignment_persists_advisory_and_git_provenance(tmp_path):
    client = make_client(tmp_path)
    release = create_release(client)
    assigned = client.post(f"/api/releases/{release['release_id']}/assignments", json={
        "finding_id": "finding-1",
        "compatibility_job_id": "11111111-1111-4111-8111-111111111111",
        "candidate_version": "3.8.7",
        "rationale": "Track all advisories addressed by the validated package patch",
    })
    assert assigned.status_code == 201
    detail = client.get(f"/api/releases/{release['release_id']}").json()
    assignment = detail["assignments"][0]
    assert assignment["package_identity"] == ":reactor-core"
    assert assignment["installed_version"] == "3.7.18"
    assert assignment["target_branch"] == "eosa/release-1"
    assert assignment["patch_sha256"]
    assert {item["advisory_id"] for item in assignment["advisories"]} == {
        "GHSA-EXAMPLE", "GHSA-EXAMPLE-2"
    }
    assert {item["verification_status"] for item in assignment["advisories"]} == {"pending"}
    assert {item["event_type"] for item in assignment["events"]} == {
        "assignment_started", "patch_integrated"
    }
    assert assignment["integrated_commit_sha"] == "a" * 40
    assert assignment["integrated_at"] is not None
    provenance = client.get("/api/releases/provenance?limit=10")
    assert provenance.status_code == 200
    assert len(provenance.json()["assignments"]) == 1
    assert provenance.json()["assignments"][0]["package_identity"] == ":reactor-core"
