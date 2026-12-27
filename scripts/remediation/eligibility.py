"""Fail-closed advisory and candidate eligibility for compatibility remediation."""
from __future__ import annotations

from scripts.vulnerability_applicability import evaluate_applicability


def bind_package_advisories(package: dict, vulnerability_document: dict) -> list[dict]:
    """Return only vulnerability findings bound to the exact canonical package identity."""
    package_id = str(package.get("package_id") or package.get("id") or "")
    purl = str(package.get("purl") or "")
    findings = vulnerability_document.get("findings") if isinstance(vulnerability_document, dict) else None
    if not isinstance(findings, list):
        return []
    bound = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if str(finding.get("package_id") or "") != package_id:
            continue
        if str(finding.get("purl") or "") != purl:
            continue
        advisory_id = str(finding.get("primary_advisory_id") or finding.get("advisory_id") or "").strip()
        if not advisory_id:
            continue
        bound.append({
            "advisory_id": advisory_id,
            "advisory_ids": sorted({str(value) for value in finding.get("advisory_ids", []) if value}),
            "affected_versions": list(finding.get("affected_versions") or []),
            "affected_ranges": list(finding.get("affected_ranges") or []),
            "source_files": list(finding.get("source_files") or []),
            "observation_ids": list(finding.get("observation_ids") or []),
            "scanner_sources": list(finding.get("scanner_sources") or []),
            "assessment_id": finding.get("assessment_id"),
            "source_commit": finding.get("source_commit"),
        })
    return sorted(bound, key=lambda item: item["advisory_id"])


def evaluate_remediation_eligibility(package: dict, candidate_version: str,
                                     advisory_evidence: list[dict]) -> dict:
    """Require confirmed installed-version impact and a candidate outside every bound advisory."""
    if not isinstance(advisory_evidence, list) or not advisory_evidence:
        return {"status": "inconclusive", "eligible": False,
                "reason": "No advisory evidence is bound to this exact canonical package identity.",
                "advisories": []}
    installed_package = dict(package)
    candidate_package = dict(package, version=candidate_version,
                             purl=str(package.get("purl") or "").rsplit("@", 1)[0] + "@" + candidate_version)
    outcomes = []
    for evidence in advisory_evidence:
        if not isinstance(evidence, dict) or not evidence.get("advisory_id"):
            return {"status": "inconclusive", "eligible": False,
                    "reason": "Advisory evidence is malformed or lacks an advisory identifier.",
                    "advisories": outcomes}
        affected_record = {
            "package": {"ecosystem": str(package.get("ecosystem") or "").title(),
                        "name": (str(package.get("namespace")) + ":" + str(package.get("name"))
                                 if package.get("namespace") else str(package.get("name") or "")),
                        "purl": str(package.get("purl") or "").rsplit("@", 1)[0]},
            "versions": evidence.get("affected_versions") or [],
            "ranges": [{"type": "ECOSYSTEM", "events": item.get("events", [])}
                       for item in evidence.get("affected_ranges") or []
                       if isinstance(item, dict) and isinstance(item.get("events"), list)],
        }
        advisory = {"id": evidence["advisory_id"], "affected": [affected_record]}
        installed = evaluate_applicability(installed_package, advisory)
        candidate = evaluate_applicability(candidate_package, advisory)
        outcomes.append({"advisory_id": evidence["advisory_id"],
                         "installed": installed["version_status"],
                         "installed_reason": installed["assessment_reason"],
                         "candidate": candidate["version_status"],
                         "candidate_reason": candidate["assessment_reason"],
                         "source_files": evidence.get("source_files", []),
                         "observation_ids": evidence.get("observation_ids", [])})
    if any(item["installed"] == "not_affected" or item["installed"] == "not_listed_as_affected" for item in outcomes):
        return {"status": "not_eligible", "eligible": False,
                "reason": "At least one bound advisory does not establish the installed package version as affected.",
                "advisories": outcomes}
    if any(item["installed"] != "affected" or item["candidate"] != "not_affected" for item in outcomes):
        return {"status": "inconclusive", "eligible": False,
                "reason": "Installed-version impact or candidate safety could not be established for every bound advisory.",
                "advisories": outcomes}
    return {"status": "eligible", "eligible": True,
            "reason": "Every bound advisory affects the installed version and excludes the proposed candidate version.",
            "advisories": outcomes}
