#!/usr/bin/env python3
"""Build, gzip and validate the single dashboard ingestion envelope."""
import argparse, gzip, hashlib, json
from pathlib import Path

def load(p): return json.loads(Path(p).read_text(encoding="utf-8"))
def main():
    p=argparse.ArgumentParser()
    for key in ("inventory","assessment","query","sbom","graph","output","product"):
        p.add_argument("--"+key,required=True)
    a=p.parse_args()
    inv,assessment,query,sbom,graph=map(load,(a.inventory,a.assessment,a.query,a.sbom,a.graph))
    if inv.get("assessment_id")!=assessment.get("assessment_id") or inv.get("source_commit")!=assessment.get("source_commit"):
        raise ValueError("Assessment and inventory identity mismatch")
    packages=inv.get("canonical_packages",[])
    outcomes=query.get("package_results",[])
    ids=[x.get("package_id") for x in packages]
    result_ids=[x.get("package_id") for x in outcomes]
    if len(ids)!=len(result_ids) or len(set(result_ids))!=len(result_ids) or set(ids)!=set(result_ids):
        raise ValueError("OSV results must cover every canonical package exactly once")
    if graph.get("collection_status")!="complete":
        raise ValueError("Dependency graph is not complete")
    findings={"normalisation_method":"canonical-inventory-direct-osv-version-assessment",
              "summary":assessment.get("summary",{}),"findings":assessment.get("findings",[])}
    payload={"assessment_id":inv["assessment_id"],"source_commit":inv["source_commit"],"product":a.product,
      "findings_document":findings,
      "evidence_document":{"sbom":sbom,
        "reconciliation":{"method":"syft-plus-maven-canonical-purl-reconciliation","summary":inv.get("summary",{})},
        "normalisation":findings,"osv_advisory_evidence":query,"dependency_graph":graph},
      "canonical_inventory_document":inv,"vulnerability_assessment_document":assessment}
    raw=json.dumps(payload,separators=(",",":"),sort_keys=True).encode()
    out=Path(a.output); out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("wb") as dst:
      with gzip.GzipFile(filename="",mode="wb",fileobj=dst,mtime=0) as gz: gz.write(raw)
    if out.stat().st_size>25*1024*1024 or len(raw)>64*1024*1024:
      raise ValueError("Dashboard payload exceeds API size limits")
    print(json.dumps({"assessment_id":inv["assessment_id"],"source_commit":inv["source_commit"],
      "canonical_packages":len(packages),"osv_package_outcomes":len(outcomes),
      "findings":len(assessment.get("findings",[])),"graph_nodes":len(graph.get("nodes",[])),
      "graph_edges":len(graph.get("edges",[])),"payload_bytes":len(raw),"gzip_bytes":out.stat().st_size},indent=2))
if __name__=="__main__": main()
