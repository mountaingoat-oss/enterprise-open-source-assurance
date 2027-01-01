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
                   ("integration_url", "TEXT"), ("integration_error", "TEXT"),
                   ("package_identity", "VARCHAR(1000)"), ("package_purl", "TEXT"),
                   ("installed_version", "VARCHAR(200)"), ("source_assessment_id", "VARCHAR(120)"),
                   ("target_branch", "VARCHAR(200)"), ("patch_sha256", "VARCHAR(64)"),
                   ("integrated_at", "TIMESTAMP"))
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
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS release_assignment_advisories (
                assignment_id VARCHAR(36) NOT NULL REFERENCES release_remediations(assignment_id) ON DELETE CASCADE,
                advisory_id VARCHAR(200) NOT NULL, original_finding_id VARCHAR(128),
                verification_status VARCHAR(40) NOT NULL DEFAULT 'pending',
                latest_assessment_id VARCHAR(120), last_observed_version VARCHAR(200),
                verified_at TIMESTAMP, verification_evidence TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (assignment_id, advisory_id)
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS release_remediation_events (
                event_id VARCHAR(36) PRIMARY KEY,
                assignment_id VARCHAR(36) NOT NULL REFERENCES release_remediations(assignment_id) ON DELETE CASCADE,
                advisory_id VARCHAR(200), event_type VARCHAR(60) NOT NULL,
                actor VARCHAR(320) NOT NULL, assessment_id VARCHAR(120),
                source_ref VARCHAR(500), source_commit VARCHAR(64), commit_sha VARCHAR(64),
                evidence_digest VARCHAR(64), details TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_release_assignment_advisories_status ON release_assignment_advisories(verification_status)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_release_remediation_events_assignment ON release_remediation_events(assignment_id, created_at)"))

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

    @router.get("/provenance")
    def list_package_provenance(limit: int = 500, user: str = Depends(current_user)):
        limit = max(1, min(limit, 2000))
        with database() as conn:
            rows = conn.execute(text("""
                SELECT a.assignment_id,a.release_id,a.package_identity,a.package_purl,
                       a.installed_version,a.candidate_version,a.status,a.source_assessment_id,
                       a.target_branch,a.validated_source_commit,a.integrated_commit_sha,
                       a.integration_url,a.patch_sha256,a.integrated_at,a.compatibility_job_id,
                       r.name AS release_name,r.repository,j.result_document AS validation_document
                FROM release_remediations a
                JOIN releases r ON r.release_id=a.release_id
                LEFT JOIN compatibility_jobs j ON j.job_id=a.compatibility_job_id
                ORDER BY a.assigned_at DESC LIMIT :limit
            """), {"limit": limit}).mappings().all()
            advisory_rows = conn.execute(text("""
                SELECT assignment_id,advisory_id,verification_status,latest_assessment_id,
                       last_observed_version,verified_at
                FROM release_assignment_advisories
                ORDER BY advisory_id
            """)).mappings().all()
        advisories = {}
        for item in advisory_rows:
            advisories.setdefault(item["assignment_id"], []).append(dict(item))
        assignments = []
        for row in rows:
            item = dict(row)
            validation_document = item.pop("validation_document", None)
            if isinstance(validation_document, str):
                try:
                    validation_document = json.loads(validation_document)
                except (TypeError, ValueError):
                    validation_document = {}
            validation_document = validation_document if isinstance(validation_document, dict) else {}
            worker_context = validation_document.get("worker_dependency_context") or {}
            scope = worker_context.get("scope") if isinstance(worker_context, dict) else {}
            selected_modules = (
                scope.get("selected_module_paths") if isinstance(scope, dict) else None
            ) or validation_document.get("selected_modules") or []
            if not isinstance(selected_modules, list):
                selected_modules = []
            item["remediated_module_selectors"] = sorted({
                str(value).strip() for value in selected_modules
                if isinstance(value, str) and value.strip()
            })
            selected_occurrences = worker_context.get("associated_occurrences") if isinstance(worker_context, dict) else []
            item["remediated_occurrence_ids"] = sorted({
                str(value.get("occurrence_id")).strip()
                for value in (selected_occurrences or [])
                if isinstance(value, dict) and value.get("occurrence_id")
            })
            item["source_occurrences"] = []
            if item.get("source_assessment_id") and item.get("package_purl"):
                with database() as occurrence_conn:
                    occurrence_rows = occurrence_conn.execute(text("""
                        SELECT d.payload
                        FROM dashboard_inventory_packages p
                        JOIN dependency_path_read_model d
                          ON d.assessment_id=p.assessment_id AND d.package_id=p.package_id
                        WHERE p.assessment_id=:assessment AND p.package_purl=:purl
                    """), {"assessment": item["source_assessment_id"], "purl": item["package_purl"]}).all()
                for occurrence_row in occurrence_rows:
                    payload = occurrence_row[0]
                    if isinstance(payload, str):
                        try:
                            payload = json.loads(payload)
                        except (TypeError, ValueError):
                            payload = {}
                    if not isinstance(payload, dict):
                        continue
                    for module in payload.get("modules") or []:
                        if not isinstance(module, dict):
                            continue
                        for path in module.get("paths") or []:
                            if not isinstance(path, dict):
                                continue
                            item["source_occurrences"].append({
                                "module_selector": module.get("module_selector") or module.get("module"),
                                "resolution_status": path.get("resolution_status") or "unknown",
                                "scope": path.get("scope"),
                                "occurrence_type": path.get("occurrence_type"),
                                "occurrence_id": path.get("occurrence_id"),
                                "occurrence_index": path.get("occurrence_index"),
                                "nodes": path.get("nodes") or [],
                            })
            item["advisories"] = advisories.get(item["assignment_id"], [])
            assignments.append(item)
        return {"assignments": assignments}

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
                       a.package_identity,a.package_purl,a.installed_version,a.source_assessment_id,
                       a.target_branch,a.patch_sha256,a.integrated_at,
                       f.package_name,f.package_version,f.advisory_id,f.severity,f.remediation_status,
                       f.document
                FROM release_remediations a JOIN finding_records f ON f.finding_id=a.finding_id
                WHERE a.release_id=:id ORDER BY a.assigned_at DESC
            """), {"id": release_id}).mappings().all()
            advisory_rows = conn.execute(text("""
                SELECT aa.assignment_id,aa.advisory_id,aa.original_finding_id,
                       aa.verification_status,aa.latest_assessment_id,aa.last_observed_version,
                       aa.verified_at,aa.verification_evidence
                FROM release_assignment_advisories aa
                JOIN release_remediations a ON a.assignment_id=aa.assignment_id
                WHERE a.release_id=:id ORDER BY aa.advisory_id
            """), {"id": release_id}).mappings().all()
            event_rows = conn.execute(text("""
                SELECT e.event_id,e.assignment_id,e.advisory_id,e.event_type,e.actor,
                       e.assessment_id,e.source_ref,e.source_commit,e.commit_sha,
                       e.evidence_digest,e.details,e.created_at
                FROM release_remediation_events e
                JOIN release_remediations a ON a.assignment_id=e.assignment_id
                WHERE a.release_id=:id ORDER BY e.created_at,e.event_id
            """), {"id": release_id}).mappings().all()
        items=[]
        for row in assignments:
            item=dict(row)
            document=item.pop("document",None)
            if isinstance(document,str):
                try: document=json.loads(document)
                except ValueError: document={}
            item["finding"]=document or {}
            item["advisories"] = [dict(advisory) for advisory in advisory_rows
                                  if advisory["assignment_id"] == item["assignment_id"]]
            item["events"] = [dict(event) for event in event_rows
                              if event["assignment_id"] == item["assignment_id"]]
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
            finding = conn.execute(text("""SELECT finding_id,package_name,advisory_id,package_version,document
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
            package_version = str(finding["package_version"] or "")
            finding_document = finding.get("document") or {}
            if isinstance(finding_document, str):
                try:
                    finding_document = json.loads(finding_document)
                except ValueError:
                    finding_document = {}
            observation_history = finding_document.get("observation_history") or []
            latest_observation = observation_history[-1] if observation_history else {}
            package_purl = str(latest_observation.get("purl") or "")
            package_identity = package_purl or (
                str(finding_document.get("ecosystem") or "").lower() + ":" +
                str(finding["package_name"] or "").strip().lower()
            )
            source_assessment_id = str(latest_observation.get("assessment_id") or "")
            package_version = conn.execute(text("SELECT package_version FROM finding_records WHERE finding_id=:id"),
                                           {"id": payload.finding_id}).scalar()
            package_advisories = conn.execute(text("""SELECT finding_id,advisory_id FROM finding_records
                WHERE lower(package_name)=lower(:package) AND package_version=:version
                  AND COALESCE(advisory_id,'') <> ''"""),
                {"package": finding["package_name"], "version": package_version}).all()
            required_advisories = {str(row[1]).strip().upper() for row in package_advisories if row[1] and str(row[1]).strip()}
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
                    integration_error=NULL,package_identity=:identity,package_purl=:purl,
                    installed_version=:installed,source_assessment_id=:assessment,target_branch=:branch,
                    patch_sha256=:patch_digest,integrated_at=NULL,assigned_at=CURRENT_TIMESTAMP
                    WHERE assignment_id=:assignment"""),
                    {"assignment": assignment_id, "rationale": payload.rationale.strip(), "user": user,
                     "job": payload.compatibility_job_id, "candidate": candidate, "commit": source_commit,
                     "identity": package_identity, "purl": package_purl, "installed": package_version,
                     "assessment": source_assessment_id, "branch": release["target_branch"],
                     "patch_digest": patch_digest})
            else:
                conn.execute(text("""INSERT INTO release_remediations
                    (assignment_id,release_id,finding_id,status,rationale,assigned_by,
                     compatibility_job_id,candidate_version,validated_source_commit,
                     package_identity,package_purl,installed_version,source_assessment_id,target_branch,patch_sha256)
                    VALUES(:assignment,:release,:finding,'integrating',:rationale,:user,:job,:candidate,:commit,
                           :identity,:purl,:installed,:assessment,:branch,:patch_digest)"""),
                    {"assignment": assignment_id, "release": release_id, "finding": payload.finding_id,
                     "rationale": payload.rationale.strip(), "user": user, "job": payload.compatibility_job_id,
                     "candidate": candidate, "commit": source_commit, "identity": package_identity,
                     "purl": package_purl, "installed": package_version, "assessment": source_assessment_id,
                     "branch": release["target_branch"], "patch_digest": patch_digest})
            for advisory_row in package_advisories:
                advisory_id = str(advisory_row[1] or "").strip().upper()
                if not advisory_id:
                    continue
                existing_advisory = conn.execute(text("""SELECT 1 FROM release_assignment_advisories
                    WHERE assignment_id=:assignment AND advisory_id=:advisory"""),
                    {"assignment": assignment_id, "advisory": advisory_id}).first()
                if not existing_advisory:
                    conn.execute(text("""INSERT INTO release_assignment_advisories
                        (assignment_id,advisory_id,original_finding_id,verification_status)
                        VALUES(:assignment,:advisory,:finding,'pending')"""),
                        {"assignment": assignment_id, "advisory": advisory_id, "finding": advisory_row[0]})
            conn.execute(text("""INSERT INTO release_remediation_events
                (event_id,assignment_id,event_type,actor,assessment_id,source_ref,source_commit,evidence_digest,details)
                VALUES(:event,:assignment,'assignment_started',:actor,:assessment,:branch,:commit,:digest,:details)"""),
                {"event": str(uuid.uuid4()), "assignment": assignment_id, "actor": user,
                 "assessment": source_assessment_id, "branch": release["target_branch"],
                 "commit": source_commit, "digest": patch_digest,
                 "details": "Compatibility-validated package remediation selected for release integration."})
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
                integrated_commit_sha=:commit,integration_url=:url,integration_error=NULL,
                integrated_at=CURRENT_TIMESTAMP
                WHERE assignment_id=:id AND status='integrating'"""),
                {"id": assignment_id, "commit": integration["integrated_commit_sha"],
                 "url": integration["url"]})
            conn.execute(text("""INSERT INTO release_remediation_events
                (event_id,assignment_id,event_type,actor,assessment_id,source_ref,source_commit,
                 commit_sha,evidence_digest,details)
                VALUES(:event,:assignment,'patch_integrated',:actor,:assessment,:branch,:source_commit,
                       :commit,:digest,:details)"""),
                {"event": str(uuid.uuid4()), "assignment": assignment_id, "actor": user,
                 "assessment": source_assessment_id, "branch": release["target_branch"],
                 "source_commit": source_commit, "commit": integration["integrated_commit_sha"],
                 "digest": patch_digest, "details": integration.get("url", "")})
        return {"assignment_id": assignment_id, "release_id": release_id,
                "finding_id": payload.finding_id, "candidate_version": candidate,
                "validated_source_commit": source_commit, "status": "integrated",
                "integrated_commit_sha": integration["integrated_commit_sha"],
                "integration_url": integration["url"], "changed_paths": integration["changed_paths"]}

    return router
