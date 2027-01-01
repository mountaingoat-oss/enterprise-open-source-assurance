import json
from fastapi import HTTPException
from sqlalchemy import text


def _json(value, default=None):
    if isinstance(value, str):
        return json.loads(value)
    return default if value is None else value


def classify_dependency_exposure(package, associations):
    """Use explicit canonical classification, or derive it from retained occurrences.

    Older persisted inventories may predate the exposure fields. Never default
    those packages to active: selected/root occurrences mean active, omitted-only
    occurrences mean omitted_dependency, and no Maven occurrence means
    inventory_only.
    """
    known_presence = package.get("dependency_presence")
    known_exposure = package.get("exposure_status")
    if known_presence in {"resolved", "omitted_only", "inventory_only"} and known_exposure in {
        "active", "omitted_dependency", "inventory_only"
    }:
        return known_presence, known_exposure, bool(package.get("active_dependency"))

    statuses = {
        str(item.get("resolution_status") or "").strip().lower()
        for item in associations if isinstance(item, dict)
    }
    resolved = bool(statuses.intersection({"selected", "root"}))
    omitted = "omitted" in statuses
    if resolved:
        return "resolved", "active", True
    if omitted:
        return "omitted_only", "omitted_dependency", False
    return "inventory_only", "inventory_only", False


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
        WHEN o.query_status='omitted_dependency' THEN 'omitted_dependency'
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
        dependency_presence, exposure_status, active_dependency = classify_dependency_exposure(
            package, module_associations
        )
        package.update({
            "observations": observations.get(pid, []),
            "module_associations": module_associations,
            "vulnerabilities": findings.get(pid, []),
            "dependency_presence": dependency_presence,
            "exposure_status": exposure_status,
            "active_dependency": active_dependency,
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
        "omitted_dependency": counts.get("omitted_dependency", 0),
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
        "unmatched_observations": _json(meta[8], []),
    }


def advisory_page(conn, assessment_id, q, outcome_filter, offset, limit):
    allowed = {"all", "no_matching", "advisory_matches", "omitted_dependency", "identity_unresolved", "unsupported", "query_failed"}
    if outcome_filter not in allowed:
        raise HTTPException(400, "Unsupported assessment outcome filter")
    exists = conn.execute(text("SELECT 1 FROM assessment_inventory WHERE assessment_id=:id"),
                          {"id": assessment_id}).first()
    if not exists:
        raise HTTPException(404, "Canonical inventory is unavailable for this assessment")
    meta = conn.execute(text("""
        SELECT source_commit FROM assessment_inventory WHERE assessment_id=:id
    """), {"id": assessment_id}).first()
    ready = conn.execute(text("SELECT 1 FROM dashboard_inventory_meta WHERE assessment_id=:id"),
                         {"id": assessment_id}).first()
    if not ready:
        raise HTTPException(503, "Inventory read model has not been backfilled for this assessment.")

    category = """CASE
      WHEN jsonb_array_length(COALESCE(o.record_document->'advisory_ids','[]'::jsonb)) > 0 THEN 'advisory_matches'
      WHEN o.query_status='queried' THEN 'no_matching'
      WHEN o.query_status='omitted_dependency' THEN 'omitted_dependency'
      WHEN o.query_status='identity_unresolved' THEN 'identity_unresolved'
      WHEN o.query_status='not_supported' THEN 'unsupported'
      ELSE 'query_failed' END"""
    params = {"id": assessment_id, "offset": offset, "limit": limit}
    where = "p.assessment_id=:id"
    if q.strip():
        where += """ AND (p.package_name ILIKE :q OR p.package_namespace ILIKE :q
                      OR p.package_version ILIKE :q OR p.package_purl ILIKE :q
                      OR p.package_ecosystem ILIKE :q)"""
        params["q"] = "%" + q.strip() + "%"
    summary_rows = conn.execute(text("""
        SELECT """ + category + """ AS category,count(*)
        FROM dashboard_inventory_packages p
        LEFT JOIN dashboard_inventory_outcomes o
          ON o.assessment_id=p.assessment_id AND o.package_id=p.package_id
        WHERE p.assessment_id=:id
        GROUP BY category
    """), {"id": assessment_id}).all()
    summary = {"no_matching": 0, "advisory_matches": 0, "omitted_dependency": 0, "identity_unresolved": 0,
               "unsupported": 0, "query_failed": 0}
    for name, count in summary_rows:
        summary[name] = count
    if outcome_filter != "all":
        where += " AND (" + category + ")=:category"
        params["category"] = outcome_filter
    total = conn.execute(text("""
        SELECT count(*) FROM dashboard_inventory_packages p
        LEFT JOIN dashboard_inventory_outcomes o
          ON o.assessment_id=p.assessment_id AND o.package_id=p.package_id
        WHERE """ + where), params).scalar_one()
    rows = conn.execute(text("""
        SELECT p.package_id,p.package_name,p.package_namespace,p.package_version,
               p.package_ecosystem,p.package_purl,o.record_document,o.query_status,
               """ + category + """ AS category
        FROM dashboard_inventory_packages p
        LEFT JOIN dashboard_inventory_outcomes o
          ON o.assessment_id=p.assessment_id AND o.package_id=p.package_id
        WHERE """ + where + """
        ORDER BY lower(p.package_name),p.package_version,p.package_id
        OFFSET :offset LIMIT :limit
    """), params).all()
    packages = []
    for pid,name,namespace,version,ecosystem,purl,raw,status,cat in rows:
        outcome = _json(raw)
        ids = outcome.get("advisory_ids") or []
        advisory_ids = list(dict.fromkeys(
            str(item.get("id")) if isinstance(item, dict) else str(item)
            for item in ids if (item.get("id") if isinstance(item, dict) else item)
        ))
        advisories = outcome.get("advisories") or []
        retrieved = len({str(item.get("id")) for item in advisories
                         if isinstance(item, dict) and item.get("id")})
        packages.append({
            "package_id": pid, "name": name, "namespace": namespace, "version": version,
            "ecosystem": ecosystem, "purl": purl, "query_status": status or "missing",
            "query_reason": outcome.get("reason"),
            "advisory_retrieval_status": outcome.get("advisory_retrieval_status"),
            "advisory_ids": advisory_ids, "advisory_count": len(advisory_ids),
            "retrieved_advisory_count": retrieved,
        })
    return {
        "assessment_id": assessment_id, "source_commit": meta[0],
        "package_total": conn.execute(text(
            "SELECT count(*) FROM dashboard_inventory_packages WHERE assessment_id=:id"
        ), {"id": assessment_id}).scalar_one(),
        "filtered_total": total, "outcome_summary": summary,
        "outcome_filter": outcome_filter, "offset": offset, "limit": limit,
        "packages": packages,
    }
