"""Release portfolio and guarded compatibility-validated remediation integration API."""
from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any, Callable

from scripts.remediation.github_releases import create_release_branch, integrate_validated_patch

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text


REQUIRED_REMEDIATION_CHECKS = (
    "advisory_eligibility", "ownership", "execution_integrity",
    "dependency_resolution", "dependency_conflicts", "build", "unit_tests",
)


def _advisory_ids_from_evidence(evidence: Any) -> set[str]:
    """Collect every advisory identifier retained in canonical package evidence."""
    identifiers: set[str] = set()
    if not isinstance(evidence, list):
        return identifiers
    for item in evidence:
        if not isinstance(item, dict):
            continue
        for key in ("id", "advisory_id"):
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                identifiers.add(value.strip().upper())
        values = item.get("advisory_ids") or []
        if isinstance(values, (list, tuple, set)):
            for value in values:
                if isinstance(value, dict):
                    value = value.get("id") or value.get("advisory_id")
                if isinstance(value, str) and value.strip():
                    identifiers.add(value.strip().upper())
    return identifiers


def _validated_patch_eligibility(result: dict[str, Any], job_status: str) -> tuple[bool, str]:
    """Warnings are acceptable only when every required gate passed and patch integrity holds."""
    status = str(result.get("status") or job_status or "").lower()
    if status not in {"passed", "passed_with_warnings"} or job_status not in {"passed", "passed_with_warnings"}:
        return False, "Validation must be passed or passed_with_warnings."
    checks = result.get("checks") or {}
    missing = [name for name in REQUIRED_REMEDIATION_CHECKS
               if str((checks.get(name) or {}).get("status") or "").lower() != "passed"]
    if missing:
        return False, "Required checks are not all passed: " + ", ".join(missing)
    patch = result.get("remediation_patch") or ""
    digest = str(result.get("remediation_patch_sha256") or "").lower()
    if not patch or not digest:
        return False, "No authenticated validated remediation patch is available; rerun validation with the patch-capture worker."
    actual = hashlib.sha256(patch.encode("utf-8")).hexdigest()
    if actual != digest:
        return False, "Stored remediation patch digest does not match its content."
    return True, ""


class ReleaseCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    product: str = Field(min_length=2, max_length=200)
    repository: str = Field(min_length=3, max_length=300)
    target_branch: str = Field(min_length=1, max_length=200)
    base_commit: str = Field(min_length=7, max_length=64)
    description: str = Field(default="", max_length=4000)


class ReleaseBranchRename(BaseModel):
    target_branch: str = Field(min_length=1, max_length=200)


class ReleaseAssignmentCreate(BaseModel):
    finding_id: str = Field(min_length=3, max_length=128)
    compatibility_job_id: str = Field(min_length=36, max_length=36)
    candidate_version: str = Field(min_length=1, max_length=200)
    rationale: str = Field(default="", max_length=2000)


def build_release_router(database: Callable, current_user: Callable, create_branch_fn: Callable = create_release_branch, integrate_patch_fn: Callable = integrate_validated_patch) -> APIRouter:
    router = APIRouter(prefix="/api/releases", tags=["release-management"])

    with database() as conn:
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS releases (
                release_id VARCHAR(36) PRIMARY KEY,
                name VARCHAR(120) NOT NULL,
                product VARCHAR(200) NOT NULL,
                repository VARCHAR(300) NOT NULL,
                target_branch VARCHAR(200) NOT NULL,
                base_commit VARCHAR(64) NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                status VARCHAR(40) NOT NULL DEFAULT 'planning',
                created_by VARCHAR(320) NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS release_remediations (
                assignment_id VARCHAR(36) PRIMARY KEY,
                release_id VARCHAR(36) NOT NULL REFERENCES releases(release_id) ON DELETE CASCADE,
                finding_id VARCHAR(128) NOT NULL REFERENCES finding_records(finding_id) ON DELETE CASCADE,
                status VARCHAR(40) NOT NULL DEFAULT 'assigned',
                rationale TEXT NOT NULL DEFAULT '',
                assigned_by VARCHAR(320) NOT NULL,
                assigned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                compatibility_job_id VARCHAR(36),
                candidate_version VARCHAR(200),
                validated_source_commit VARCHAR(64),
                integrated_commit_sha VARCHAR(64),
                integration_url TEXT,
                integration_error TEXT,
                UNIQUE(release_id, finding_id)
            )
        """))
        columns = (("compatibility_job_id", "VARCHAR(36)"),
                   ("candidate_version", "VARCHAR(200)"),
                   ("validated_source_commit", "VARCHAR(64)"),
                   ("integrated_commit_sha", "VARCHAR(64)"),
                   ("integration_url", "TEXT"), ("integration_error", "TEXT"))
        for column, definition in columns:
            if conn.dialect.name == "postgresql":
                conn.execute(text("ALTER TABLE release_remediations ADD COLUMN IF NOT EXISTS " + column + " " + definition))
            else:
                try:
                    conn.execute(text("ALTER TABLE release_remediations ADD COLUMN " + column + " " + definition))
                except Exception:
                    pass
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_release_remediations_release ON release_remediations(release_id, assigned_at)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_release_remediations_finding ON release_remediations(finding_id)"))

    @router.get("")
    def list_releases(user: str = Depends(current_user)):
        with database() as conn:
            rows = conn.execute(text("""
                SELECT r.release_id, r.name, r.product, r.repository, r.target_branch,
                       r.base_commit, r.description, r.status, r.created_by, r.created_at,
                       COUNT(a.assignment_id) AS assignment_count
                FROM releases r LEFT JOIN release_remediations a ON a.release_id=r.release_id
                GROUP BY r.release_id ORDER BY r.created_at DESC
            """)).mappings().all()
        return {"releases": [dict(row) for row in rows]}

    @router.post("", status_code=201)
    def create_release(payload: ReleaseCreate, user: str = Depends(current_user)):
        repository = payload.repository.strip()
        branch = payload.target_branch.strip()
        base_commit = payload.base_commit.strip().lower()
        with database() as conn:
            existing = conn.execute(text("""
                SELECT release_id FROM releases
                WHERE lower(repository)=lower(:repository)
                  AND target_branch=:branch
                LIMIT 1
            """), {"repository": repository, "branch": branch}).first()
            if existing:
                raise HTTPException(409, "A release already exists for this repository and target branch. Open the existing release instead.")
        try:
            branch_result = create_branch_fn(repository, branch, base_commit)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except Exception as exc:
            raise HTTPException(502, f"GitHub branch creation failed: {exc}") from exc

        release_id = str(uuid.uuid4())
        with database() as conn:
            conn.execute(text("""
                INSERT INTO releases(release_id,name,product,repository,target_branch,
                    base_commit,description,created_by)
                VALUES(:id,:name,:product,:repository,:branch,:commit,:description,:user)
            """), {"id": release_id, "name": payload.name.strip(), "product": payload.product.strip(),
                   "repository": repository, "branch": branch,
                   "commit": base_commit, "description": payload.description.strip(),
                   "user": user})
            row = conn.execute(text("SELECT * FROM releases WHERE release_id=:id"), {"id": release_id}).mappings().one()
        result = dict(row)
        result["github_branch_url"] = branch_result["url"]
        result["github_branch_created"] = branch_result["created"]
        return {"release": result}

    @router.get("/remediation-packages")
    def remediation_packages(release_id: str | None = None, user: str = Depends(current_user)):
        with database() as conn:
            rows = conn.execute(text("""
                SELECT finding_id,package_name,package_version,advisory_id,severity
                FROM finding_records
                WHERE COALESCE(package_name,'') <> ''
                ORDER BY lower(package_name), package_version, advisory_id
            """)).mappings().all()
        groups = {}
        for row in rows:
            key = (str(row["package_name"]).strip().lower(), str(row["package_version"] or "").strip())
            group = groups.setdefault(key, {
                "package_name": row["package_name"], "installed_version": row["package_version"],
                "finding_id": row["finding_id"], "finding_ids": [], "advisories": [], "severities": set()
            })
            group["finding_ids"].append(row["finding_id"])
            if row["advisory_id"]:
                group["advisories"].append({"finding_id": row["finding_id"],
                    "advisory_id": row["advisory_id"], "severity": row["severity"]})
            if row["severity"]:
                group["severities"].add(row["severity"])
        assigned_keys = set()
        if release_id:
            with database() as conn:
                assigned_rows = conn.execute(text("""SELECT f.package_name,f.package_version
                    FROM release_remediations a JOIN finding_records f ON f.finding_id=a.finding_id
                    WHERE a.release_id=:release AND a.status IN ('integrating','integrated')"""),
                    {"release": release_id}).all()
            assigned_keys = {(str(row[0]).strip().lower(), str(row[1] or "").strip()) for row in assigned_rows}
        packages = []
        for key, group in groups.items():
            group["advisories"] = sorted(group["advisories"], key=lambda item: item["advisory_id"])
            group["advisory_count"] = len(group["advisories"])
            group["severities"] = sorted(group["severities"])
            group["assigned"] = key in assigned_keys
            packages.append(group)
        return {"packages": packages}

    @router.get("/validated-compatibility-jobs")
    def validated_compatibility_jobs(finding_id: str, user: str = Depends(current_user)):
        with database() as conn:
            finding = conn.execute(text("SELECT package_name,package_version FROM finding_records WHERE finding_id=:id"),
                                   {"id": finding_id}).mappings().first()
            if not finding:
                raise HTTPException(404, "Finding/remediation record not found")
            package_findings = conn.execute(text("""SELECT advisory_id FROM finding_records
                WHERE lower(package_name)=lower(:package) AND package_version=:version
                  AND COALESCE(advisory_id,'') <> ''"""),
                {"package": finding["package_name"], "version": finding["package_version"]}).all()
            required_advisories = {str(row[0]).strip().upper() for row in package_findings if row[0] and str(row[0]).strip()}
            rows = conn.execute(text("""SELECT job_id,candidate_version,source_commit,status,result_document
                FROM compatibility_jobs WHERE status IN ('passed','passed_with_warnings') ORDER BY created_at DESC LIMIT 500""")).all()
        matches = []
        for job_id, candidate, source_commit, job_status, document in rows:
            result = json.loads(document)
            package = result.get("package") or {}
            package_name = str(package.get("name") or package.get("package_name") or package.get("artifact_id") or "")
            advisory_ids = _advisory_ids_from_evidence(result.get("advisory_evidence"))
            finding_package = str(finding["package_name"] or "").rsplit(":", 1)[-1].strip().lower()
            if not package_name or package_name.rsplit(":", 1)[-1].strip().lower() != finding_package:
                continue
            if not required_advisories.issubset(advisory_ids):
                continue
            eligible, _reason = _validated_patch_eligibility(result, str(job_status))
            if not eligible:
                continue
            matches.append({"job_id": job_id, "candidate_version": candidate,
                            "source_commit": source_commit, "status": result.get("status"),
                            "warnings": result.get("warnings") or [],
                            "advisory_ids": sorted(advisory_ids)})
        return {"finding_id": finding_id, "jobs": matches}

    @router.get("/{release_id}")
    def get_release(release_id: str, user: str = Depends(current_user)):
        with database() as conn:
            release = conn.execute(text("SELECT * FROM releases WHERE release_id=:id"), {"id": release_id}).mappings().first()
            if not release:
                raise HTTPException(404, "Release not found")
            assignments = conn.execute(text("""
                SELECT a.assignment_id,a.finding_id,a.status,a.rationale,a.assigned_by,a.assigned_at,
                       a.compatibility_job_id,a.candidate_version,a.validated_source_commit,
                       a.integrated_commit_sha,a.integration_url,a.integration_error,
                       f.package_name,f.package_version,f.advisory_id,f.severity,f.remediation_status,
                       f.document
                FROM release_remediations a JOIN finding_records f ON f.finding_id=a.finding_id
                WHERE a.release_id=:id ORDER BY a.assigned_at DESC
            """), {"id": release_id}).mappings().all()
        items=[]
        for row in assignments:
            item=dict(row)
            document=item.pop("document",None)
            if isinstance(document,str):
                try: document=json.loads(document)
                except ValueError: document={}
            item["finding"]=document or {}
            items.append(item)
        return {"release": dict(release), "assignments": items}

    @router.put("/{release_id}/branch")
    def migrate_release_branch(release_id: str, payload: ReleaseBranchRename,
                               user: str = Depends(current_user)):
        new_branch = payload.target_branch.strip()
        if not new_branch.startswith("eosa/release/"):
            raise HTTPException(422, "Release branches must use eosa/release/<product-version>/<release-id>.")
        with database() as conn:
            release = conn.execute(text("""SELECT repository,target_branch,base_commit
                FROM releases WHERE release_id=:id"""), {"id": release_id}).mappings().first()
            if not release:
                raise HTTPException(404, "Release not found")
            if release["target_branch"] == new_branch:
                return {"release_id": release_id, "target_branch": new_branch, "changed": False}
            duplicate = conn.execute(text("""SELECT release_id FROM releases
                WHERE lower(repository)=lower(:repository) AND target_branch=:branch
                  AND release_id<>:id LIMIT 1"""),
                {"repository": release["repository"], "branch": new_branch, "id": release_id}).first()
            if duplicate:
                raise HTTPException(409, "Another EOSA release already uses this repository and target branch.")
            latest = conn.execute(text("""SELECT integrated_commit_sha FROM release_remediations
                WHERE release_id=:id AND status='integrated' AND integrated_commit_sha IS NOT NULL
                ORDER BY assigned_at DESC LIMIT 1"""), {"id": release_id}).scalar()
            source_commit = str(latest or release["base_commit"])
        try:
            branch_result = create_branch_fn(str(release["repository"]), new_branch, source_commit)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except Exception as exc:
            raise HTTPException(502, f"GitHub release branch creation failed: {exc}") from exc
        with database() as conn:
            conn.execute(text("""UPDATE releases SET target_branch=:branch,
                updated_at=CURRENT_TIMESTAMP WHERE release_id=:id AND target_branch=:old"""),
                {"branch": new_branch, "id": release_id, "old": release["target_branch"]})
        return {"release_id": release_id, "previous_branch": release["target_branch"],
                "target_branch": new_branch, "source_commit": source_commit,
                "github_branch_url": branch_result.get("url"),
                "github_branch_created": branch_result.get("created", True), "changed": True}

    @router.post("/{release_id}/assignments", status_code=201)
    def assign_remediation(release_id: str, payload: ReleaseAssignmentCreate,
                           user: str = Depends(current_user)):
        with database() as conn:
            release = conn.execute(text("SELECT repository,target_branch FROM releases WHERE release_id=:id"),
                                   {"id": release_id}).mappings().first()
            if not release:
                raise HTTPException(404, "Release not found")
            finding = conn.execute(text("""SELECT finding_id,package_name,advisory_id
                FROM finding_records WHERE finding_id=:id"""), {"id": payload.finding_id}).mappings().first()
            if not finding:
                raise HTTPException(404, "Finding/remediation record not found")
            job_row = conn.execute(text("""SELECT candidate_version,source_commit,status,result_document
                FROM compatibility_jobs WHERE job_id=:job"""), {"job": payload.compatibility_job_id}).first()
            if not job_row:
                raise HTTPException(404, "Compatibility validation job not found")
            candidate, source_commit, job_status, result_document = job_row
            result = json.loads(result_document)
            if candidate != payload.candidate_version:
                raise HTTPException(409, "Candidate version does not match the selected compatibility job")
            eligible, eligibility_reason = _validated_patch_eligibility(result, str(job_status))
            if not eligible:
                raise HTTPException(409, eligibility_reason)
            patch = result.get("remediation_patch") or ""
            patch_digest = result.get("remediation_patch_sha256") or ""
            package = result.get("package") or {}
            package_name = str(package.get("name") or package.get("package_name") or package.get("artifact_id") or "")
            advisory_ids = _advisory_ids_from_evidence(result.get("advisory_evidence"))
            finding_package = str(finding["package_name"] or "").rsplit(":", 1)[-1].strip().lower()
            if not package_name or package_name.rsplit(":", 1)[-1].strip().lower() != finding_package:
                raise HTTPException(409, "Compatibility job package does not match the selected finding")
            if str(result.get("source_repository") or "").lower() != str(release["repository"]).lower():
                raise HTTPException(409, "Compatibility job source repository does not match the release repository")
            package_version = conn.execute(text("SELECT package_version FROM finding_records WHERE finding_id=:id"),
                                           {"id": payload.finding_id}).scalar()
            package_advisories = conn.execute(text("""SELECT advisory_id FROM finding_records
                WHERE lower(package_name)=lower(:package) AND package_version=:version
                  AND COALESCE(advisory_id,'') <> ''"""),
                {"package": finding["package_name"], "version": package_version}).all()
            required_advisories = {str(row[0]).strip().upper() for row in package_advisories if row[0] and str(row[0]).strip()}
            if not required_advisories.issubset(advisory_ids):
                raise HTTPException(409, "Compatibility job does not contain evidence for every advisory associated with this package version")
            existing = conn.execute(text("""SELECT assignment_id,status FROM release_remediations
                WHERE release_id=:release AND finding_id=:finding"""),
                {"release": release_id, "finding": payload.finding_id}).first()
            if existing and existing[1] != "failed":
                raise HTTPException(409, "This remediation is already assigned or integrating in the release")
            assignment_id = existing[0] if existing else str(uuid.uuid4())
            if existing:
                conn.execute(text("""UPDATE release_remediations SET status='integrating',rationale=:rationale,
                    assigned_by=:user,compatibility_job_id=:job,candidate_version=:candidate,
                    validated_source_commit=:commit,integrated_commit_sha=NULL,integration_url=NULL,
                    integration_error=NULL,assigned_at=CURRENT_TIMESTAMP WHERE assignment_id=:assignment"""),
                    {"assignment": assignment_id, "rationale": payload.rationale.strip(), "user": user,
                     "job": payload.compatibility_job_id, "candidate": candidate, "commit": source_commit})
            else:
                conn.execute(text("""INSERT INTO release_remediations
                    (assignment_id,release_id,finding_id,status,rationale,assigned_by,
                     compatibility_job_id,candidate_version,validated_source_commit)
                    VALUES(:assignment,:release,:finding,'integrating',:rationale,:user,:job,:candidate,:commit)"""),
                    {"assignment": assignment_id, "release": release_id, "finding": payload.finding_id,
                     "rationale": payload.rationale.strip(), "user": user, "job": payload.compatibility_job_id,
                     "candidate": candidate, "commit": source_commit})
        try:
            integration = integrate_patch_fn(str(release["repository"]), str(release["target_branch"]),
                                             str(source_commit), str(patch), str(patch_digest),
                                             str(candidate), assignment_id)
        except Exception as exc:
            with database() as conn:
                conn.execute(text("""UPDATE release_remediations SET status='failed',integration_error=:error
                    WHERE assignment_id=:id AND status='integrating'"""),
                    {"id": assignment_id, "error": str(exc)[:2000]})
            raise HTTPException(409, "Release integration failed safely: " + str(exc)[:1500]) from exc
        with database() as conn:
            conn.execute(text("""UPDATE release_remediations SET status='integrated',
                integrated_commit_sha=:commit,integration_url=:url,integration_error=NULL
                WHERE assignment_id=:id AND status='integrating'"""),
                {"id": assignment_id, "commit": integration["integrated_commit_sha"],
                 "url": integration["url"]})
        return {"assignment_id": assignment_id, "release_id": release_id,
                "finding_id": payload.finding_id, "candidate_version": candidate,
                "validated_source_commit": source_commit, "status": "integrated",
                "integrated_commit_sha": integration["integrated_commit_sha"],
                "integration_url": integration["url"], "changed_paths": integration["changed_paths"]}

    return router
