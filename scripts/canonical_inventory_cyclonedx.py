#!/usr/bin/env python3
"""Create a CycloneDX 1.5 SBOM from EOSA's canonical package inventory."""
import argparse, json
from pathlib import Path

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--inventory",required=True); p.add_argument("--output",required=True)
    a=p.parse_args()
    inv=json.loads(Path(a.inventory).read_text())
    components=[]
    for item in inv.get("canonical_packages",[]):
        purl=item.get("purl")
        if not purl: raise ValueError("Canonical package without PURL cannot enter CycloneDX")
        components.append({
            "type":"library","bom-ref":purl,"name":item.get("name") or purl,
            **({"group":item["namespace"]} if item.get("namespace") else {}),
            **({"version":item["version"]} if item.get("version") else {}),
            "purl":purl,
            "properties":[{"name":"eosa:package_id","value":item["package_id"]},
                          {"name":"eosa:identity_status","value":item.get("identity_status","unknown")}]
        })
    doc={"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
         "metadata":{"component":{"type":"application","name":"EOSA canonical inventory",
                                   "version":inv.get("source_commit","unknown")}},
         "components":components}
    Path(a.output).parent.mkdir(parents=True,exist_ok=True)
    Path(a.output).write_text(json.dumps(doc,indent=2,sort_keys=True)+"\n")
    print(f"Generated CycloneDX with {len(components)} canonical components")
if __name__=="__main__": main()
