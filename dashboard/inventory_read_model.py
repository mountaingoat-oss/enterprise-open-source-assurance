import json
from fastapi import HTTPException
from sqlalchemy import text


def _json(value):
    return json.loads(value) if isinstance(value, str) else (value or {})


def inventory_page(conn, assessment_id, q, outcome, offset, limit):
    meta = conn.execute(text("""
        SELECT a.source_commit,a.product,a.created_at,m.generation,m.inventory_summary,
               m.vulnerability_summary,m.semantics,m.package_total,m.unmatched_observations
        FROM assessment_inventory a
        JOIN dashboard_inventory_meta m USING (assessment_id)
        WHERE a.assessment_id=:id
    """), {"id": assessment_id}).first()
    if meta is None:
        exists = conn.execute(text("SELECT 1 FROM assessment_inventory WHERE assessment_id=:id"),
                              {"id": assessment_id}).first()
        if exists:
            raise HTTPException(503, "Inventory read model has not been backfilled for this assessment.")
        raise HTTPException(404, "Canonical inventory is unavailable for this assessment.")

    generation, inv_summary, vuln_summary, semantics = (_json(meta[i]) for i in (3, 4, 5, 6))
    where = "p.assessment_id=:id"
    params = {"id": assessment_id, "offset": offset, "limit": limit}
    if q.strip():
        where += """ AND (p.package_name ILIKE :q OR p.package_namespace ILIKE :q
                      OR p.package_version ILIKE :q OR p.package_purl ILIKE :q
                      OR p.package_ecosystem ILIKE :q)"""
        params["q"] = "%" + q.strip() + "%"

    status = """CASE
        WHEN o.query_status='identity_unresolved' THEN 'identity_unresolved'
        WHEN o.query_status='not_supported' THEN 'unsupported'
        WHEN o.query_status='query_failed' THEN 'query_failed'
        WHEN o.query_status='queried' AND EXISTS (
            SELECT 1 FROM dashboard_inventory_findings f
            WHERE f.assessment_id=p.assessment_id AND f.package_id=p.package_id
        ) THEN 'advisory_matches'
        WHEN o.query_status='queried' THEN 'no_matching_advisories'
        ELSE 'assessment_unavailable' END"""
    if outcome:
        where += " AND (" + status + ")=:outcome"
        params["outcome"] = outcome

    filtered_total = conn.execute(text("""
        SELECT count(*) FROM dashboard_inventory_packages p
        LEFT JOIN dashboard_inventory_outcomes o
          ON o.assessment_id=p.assessment_id AND o.package_id=p.package_id
        WHERE """ + where), params).scalar_one()
    rows = conn.execute(text("""
        SELECT p.package_id,p.package_document,o.record_document,""" + status + """ AS assessment_status
        FROM dashboard_inventory_packages p
        LEFT JOIN dashboard_inventory_outcomes o
          ON o.assessment_id=p.assessment_id AND o.package_id=p.package_id
        WHERE """ + where + """
        ORDER BY lower(p.package_name),p.package_version,p.package_purl
        OFFSET :offset LIMIT :limit
    """), params).all()
    ids = [row[0] for row in rows]

    def grouped(table):
        if not ids:
            return {}
        result = {}
        statement = text("SELECT package_id,record_document FROM " + table +
                         " WHERE assessment_id=:id AND package_id = ANY(:ids)")
        for pid, document in conn.execute(statement, {"id": assessment_id, "ids": ids}):
            result.setdefault(pid, []).append(_json(document))
        return result

    observations = grouped("dashboard_inventory_observations")
    associations = grouped("dashboard_inventory_associations")
    findings = grouped("dashboard_inventory_findings")
    packages = []
    for pid, raw_package, raw_outcome, state in rows:
        package = _json(raw_package)
        query_result = _json(raw_outcome)
        module_associations = associations.get(pid, [])
        package.update({
            "observations": observations.get(pid, []),
            "module_associations": module_associations,
            "vulnerabilities": findings.get(pid, []),
            "vulnerability_count": len(findings.get(pid, [])),
            "module_count": len({x.get("module_selector") for x in module_associations}),
            "normalized_module_associations": [],
            "assessment_status": state,
            "query_status": query_result.get("query_status"),
            "query_reason": query_result.get("query_reason"),
            "advisory_ids": query_result.get("advisory_ids", []),
            "advisory_retrieval_status": query_result.get("advisory_retrieval_status"),
        })
        packages.append(package)

    counts = vuln_summary.get("query_status_counts", {})
    matches = vuln_summary.get("packages_with_matches", 0)
    outcome_summary = {
        "no_matching_advisories": max(0, counts.get("queried", 0) - matches),
        "advisory_matches": matches,
        "identity_unresolved": counts.get("identity_unresolved", 0),
        "unsupported": counts.get("not_supported", 0),
        "query_failed": counts.get("query_failed", 0),
        "assessment_unavailable": max(0, meta[7] - sum(counts.values())),
        "matched_package_advisory_pairs": vuln_summary.get("matched_package_advisory_pairs", 0),
        "version_assessment_counts": vuln_summary.get("version_assessment_counts", {}),
    }
    return {
        "assessment_id": assessment_id, "source_commit": meta[0], "product": meta[1],
        "created_at": str(meta[2]), "generation": generation,
        "summary": inv_summary, "vulnerability_summary": vuln_summary,
        "outcome_summary": outcome_summary, "semantics": semantics,
        "package_total": meta[7], "filtered_total": filtered_total,
        "offset": offset, "limit": limit, "packages": packages,
        "unmatched_observations": _json(meta[8]),
    }
