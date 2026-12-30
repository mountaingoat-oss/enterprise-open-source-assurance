from contextlib import contextmanager

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from dashboard.release_management import build_release_router


def make_client(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'release-test.sqlite3'}")

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE finding_records (
                finding_id VARCHAR(128) PRIMARY KEY,
                document JSON,
                severity VARCHAR(20) NOT NULL DEFAULT '',
                disposition VARCHAR(40) NOT NULL DEFAULT '',
                remediation_status VARCHAR(40) NOT NULL DEFAULT '',
                impact_status VARCHAR(80) NOT NULL DEFAULT '',
                latest_observation_status VARCHAR(80) NOT NULL DEFAULT '',
                package_name TEXT NOT NULL DEFAULT '',
                advisory_id TEXT NOT NULL DEFAULT '',
                package_version TEXT NOT NULL DEFAULT ''
            )
        """))
        conn.execute(text("""
            INSERT INTO finding_records(finding_id,document,severity,package_name,advisory_id,package_version)
            VALUES('finding-1','{}','HIGH','reactor-core','GHSA-example','3.7.18')
        """))

    @contextmanager
    def database():
        with engine.begin() as conn:
            yield conn

    app = FastAPI()
    app.include_router(
        build_release_router(
            database,
            lambda: "reviewer@example.com",
            lambda repository, branch, commit: {
                "branch": branch,
                "sha": commit,
                "url": f"https://github.com/{repository}/tree/{branch}",
                "created": True,
            },
        )
    )
    return TestClient(app)


def test_release_create_and_list(tmp_path):
    client = make_client(tmp_path)
    response = client.post("/api/releases", json={
        "name": "NiFi Release 1",
        "product": "Apache NiFi",
        "repository": "mountaingoat-oss/nifi",
        "target_branch": "eosa/release-1",
        "base_commit": "052c642584c4762ef88ea272d8fbafab3f61fabe",
        "description": "Cumulative remediation release",
    })
    assert response.status_code == 201
    release = response.json()["release"]
    assert release["target_branch"] == "eosa/release-1"
    listed = client.get("/api/releases").json()["releases"]
    assert len(listed) == 1
    assert listed[0]["assignment_count"] == 0


def test_assign_existing_remediation_to_release(tmp_path):
    client = make_client(tmp_path)
    release = client.post("/api/releases", json={
        "name": "NiFi Release 1",
        "product": "Apache NiFi",
        "repository": "mountaingoat-oss/nifi",
        "target_branch": "eosa/release-1",
        "base_commit": "052c642584c4762ef88ea272d8fbafab3f61fabe",
    }).json()["release"]
    assigned = client.post(f"/api/releases/{release['release_id']}/assignments",
                           json={"finding_id": "finding-1", "rationale": "Track in release"})
    assert assigned.status_code == 201
    detail = client.get(f"/api/releases/{release['release_id']}").json()
    assert len(detail["assignments"]) == 1
    assert detail["assignments"][0]["advisory_id"] == "GHSA-example"
    duplicate = client.post(f"/api/releases/{release['release_id']}/assignments",
                            json={"finding_id": "finding-1"})
    assert duplicate.status_code == 409



def test_duplicate_repository_branch_is_rejected(tmp_path):
    client = make_client(tmp_path)
    payload = {
        "name": "NiFi Release 1",
        "product": "Apache NiFi",
        "repository": "mountaingoat-oss/nifi",
        "target_branch": "eosa/release-1",
        "base_commit": "052c642584c4762ef88ea272d8fbafab3f61fabe",
    }
    assert client.post("/api/releases", json=payload).status_code == 201
    duplicate = client.post("/api/releases", json={**payload, "name": "Another name"})
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"]["release_id"] == client.get("/api/releases").json()["releases"][0]["release_id"]
