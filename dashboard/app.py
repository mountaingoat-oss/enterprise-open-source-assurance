                         "workflow_url": payload.run_url, "workflow_registered_at": datetime.now(timezone.utc).isoformat(),
                         "worker_token_hash": hashlib.sha256(worker_token.encode()).hexdigest()})
        updated = conn.execute(text("UPDATE compatibility_jobs SET status='running',result_document=:doc,updated_at=CURRENT_TIMESTAMP WHERE job_id=:job AND status IN ('queued','running')"),
                               {"doc": json.dumps(document), "job": job_id}).rowcount
        if updated != 1:
            raise HTTPException(409, "Compatibility job state changed during workflow registration")
        job = {"job_id": job_id, "assessment_id": row[0], "package_id": row[1],
               "candidate_version": row[2], "source_commit": row[3],
               "source_repository": document.get("source_repository"),
               "package": document.get("package"),
               # Keep the complete remediation context in the workflow response so
               # the Actions Summary preserves the full audit/impact view. The worker
               # receives a separate selected-module-only projection.
               "dependency_context": document.get("dependency_context"),
               "worker_dependency_context": document.get("worker_dependency_context"),
               "advisory_evidence": document.get("advisory_evidence") or [],
               "worker_token": worker_token}
    return {"job_id": job_id, "status": "running", "workflow_run_id": payload.run_id, "job": job}


@app.post("/api/internal/compatibility/jobs/{job_id}/workflow-failure")
def mark_compatibility_workflow_failure(job_id: str, request: Request):
    """Fail closed when a GitHub runner exits before authenticated evidence submission."""
    _worker_bearer(request, EOSA_WORKER_DISPATCHER_TOKEN)
    with database() as conn:
        row = conn.execute(text("SELECT result_document FROM compatibility_jobs WHERE job_id=:job AND status='running'"), {"job": job_id}).first()
        if row is None:
            return {"job_id": job_id, "status": "unchanged"}
        document = json.loads(row[0])