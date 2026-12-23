import json
from fastapi import HTTPException
from sqlalchemy import text

def inventory_page(conn, assessment_id, q, outcome, offset, limit):
    meta = conn.execute(text("SELECT source_commit,product,created_at, inventory_document::jsonb->'generation', inventory_document::jsonb->'summary', vulnerability_document::jsonb->'summary', vulnerability_document::jsonb->'semantics', jsonb_array_length(COALESCE(inventory_document::jsonb->'canonical_packages','[]'::jsonb)), vulnerability_document::jsonb->'unmatched_observations' FROM assessment_inventory WHERE assessment_id=:id"), {"id":assessment_id}).first()
    if meta is None: raise HTTPException(404, "Canonical inventory is unavailable for this assessment.")
    def obj(v): return json.loads(v) if isinstance(v,str) else (v or {})
    generation, invs, vs, semantics = [obj(meta[i]) for i in (3,4,5,6)]
    where = "p.assessment_id=:id"
    params = {"id":assessment_id,"offset":offset,"limit":limit}
    if q.strip():
        where += " AND (p.package_name ILIKE :q OR p.package_namespace ILIKE :q OR p.package_version ILIKE :q OR p.package_purl ILIKE :q OR p.package_ecosystem ILIKE :q)"
        params["q"] = "%"+q.strip()+"%"
    status = "CASE WHEN o.query_status='identity_unresolved' THEN 'identity_unresolved' WHEN o.query_status='not_supported' THEN 'unsupported' WHEN o.query_status='query_failed' THEN 'query_failed' WHEN o.query_status='queried' AND EXISTS (SELECT 1 FROM dashboard_inventory_findings f WHERE f.assessment_id=p.assessment_id AND f.package_id=p.package_id) THEN 'advisory_matches' WHEN o.query_status='queried' THEN 'no_matching_advisories' ELSE 'assessment_unavailable' END"
    if outcome:
        where += " AND ("+status+")=:outcome"
        params["outcome"] = outcome
    total = conn.execute(text("SELECT count(*) FROM dashboard_inventory_packages p LEFT JOIN dashboard_inventory_outcomes o ON o.assessment_id=p.assessment_id AND o.package_id=p.package_id WHERE "+where),params).scalar_one()
    rows = conn.execute(text("SELECT p.package_id,p.package_document,o.record_document,"+status+" FROM dashboard_inventory_packages p LEFT JOIN dashboard_inventory_outcomes o ON o.assessment_id=p.assessment_id AND o.package_id=p.package_id WHERE "+where+" ORDER BY lower(p.package_name),p.package_version,p.package_purl OFFSET :offset LIMIT :limit"),params).all()
    ids = [r[0] for r in rows]
    def grouped(table):
        if not ids: return {}
        result = {}
        records = conn.execute(text("SELECT package_id,record_document FROM "+table+" WHERE assessment_id=:id AND package_id = ANY(:ids)"),{"id":assessment_id,"ids":ids}).all()
        for pid, doc in records: result.setdefault(pid,[]).append(obj(doc))
        return result
    obs, assocs, findings = (grouped(t) for t in ("dashboard_inventory_observations","dashboard_inventory_associations","dashboard_inventory_findings"))
    packages = []
    for pid, raw, outcome_doc, state in rows:
        p = obj(raw); o = obj(outcome_doc); a=assocs.get(pid,[]); f=findings.get(pid,[])
        p.update({"observations":obs.get(pid,[]),"module_associations":a,"vulnerabilities":f,"vulnerability_count":len(f),"module_count":len({x.get('module_selector') for x in a}),"normalized_module_associations":[],"assessment_status":state,"query_status":o.get('query_status'),"query_reason":o.get('query_reason'),"advisory_ids":o.get('advisory_ids',[]),"advisory_retrieval_status":o.get('advisory_retrieval_status')})
        packages.append(p)
    counts=vs.get('query_status_counts',{}); matches=vs.get('packages_with_matches',0)
    summary={"no_matching_advisories":max(0,counts.get('queried',0)-matches),"advisory_matches":matches,"identity_unresolved":counts.get('identity_unresolved',0),"unsupported":counts.get('not_supported',0),"query_failed":counts.get('query_failed',0),"assessment_unavailable":max(0,meta[7]-sum(counts.values())),"matched_package_advisory_pairs":vs.get('matched_package_advisory_pairs',0),"version_assessment_counts":vs.get('version_assessment_counts',{})}
    return {"assessment_id":assessment_id,"source_commit":meta[0],"product":meta[1],"created_at":str(meta[2]),"generation":generation,"summary":invs,"vulnerability_summary":vs,"outcome_summary":summary,"semantics":semantics,"package_total":meta[7],"filtered_total":total,"offset":offset,"limit":limit,"packages":packages,"unmatched_observations":obj(meta[8])}
