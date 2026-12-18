#!/usr/bin/env python3
"""Maintain a customer-owned, cross-assessment finding and remediation register."""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

DISPOSITIONS = {"needs_review", "applicable", "not_applicable", "accepted_exception"}
DISPOSITION_TRANSITIONS = {
    "needs_review": {"applicable", "not_applicable", "accepted_exception"},
    "applicable": {"not_applicable", "accepted_exception"},
    "not_applicable": {"needs_review", "applicable"},
    "accepted_exception": {"needs_review", "applicable", "not_applicable"},
}
REMEDIATION_STATES = {
    "not_started", "planned", "in_progress", "fixed", "retest_pending", "verified", "reopened"
}
REMEDIATION_TRANSITIONS = {
    "not_started": {"planned", "in_progress"},
    "planned": {"in_progress", "not_started"},
    "in_progress": {"fixed", "planned"},
    "fixed": {"retest_pending", "in_progress"},
    "retest_pending": {"verified", "reopened", "in_progress"},
    "verified": {"reopened"},
    "reopened": {"planned", "in_progress"},
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_finding_id(finding: dict) -> str:
    """Identity excludes scanner, path, severity and other mutable provenance."""
    identity = {
        "ecosystem": str(finding.get("ecosystem") or "").strip().lower(),
        "package_name": str(finding.get("package_name") or "").strip(),
        "package_version": str(finding.get("package_version") or "UNKNOWN").strip(),
        "advisory_id": str(finding.get("primary_advisory_id") or finding.get("advisory_id") or "").strip().upper(),
    }
    if not identity["package_name"] and finding.get("purl"):
        identity["purl"] = str(finding["purl"]).strip()
    if not identity["advisory_id"]:
        raise ValueError("Finding has no primary advisory identity; cannot create a vulnerability register ID.")
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return "EOSA-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20]


def new_register(product: str = "unknown") -> dict:
    return {
        "schema_version": "0.2",
        "register_semantics": (
            "Customer-owned system of record. Assessment observations are append-only. "
            "Disposition and remediation are separate reviewer-controlled dimensions. "
            "Absence from an assessment never closes a finding."
        ),
        "product": product,
        "created_at": now_iso(),
        "updated_at": now_iso(),
        "findings": {},
        "assessment_history": [],
    }


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        stream.write(payload)
        temporary = Path(stream.name)
    temporary.replace(path)


def load_register(path: Path) -> dict:
    if not path.exists():
        return new_register()
    register = json.loads(path.read_text(encoding="utf-8"))
    if register.get("schema_version") != "0.2" or not isinstance(register.get("findings"), dict):
        raise ValueError("Unsupported or invalid register. Expected schema_version 0.2.")
    return register


def _impact_by_finding_id(impact_document: dict | None, source_commit: str) -> dict[str, dict]:
    if impact_document is None:
        return {}
    graph = impact_document.get("graph") or {}
    impact_commit = graph.get("source_commit")
    if not impact_commit or (source_commit and impact_commit != source_commit):
        raise ValueError("Dependency impact graph source commit does not match the assessment source commit.")
    indexed = {}
    for collection in ("impacted_findings", "unmatched_findings", "out_of_scope_findings"):
        for item in impact_document.get(collection, []) or []:
            try:
                indexed[stable_finding_id(item)] = item
            except ValueError:
                continue
    return indexed


def ingest_observations(
    register: dict, vulnerability_result: dict, assessment_id: str,
    source_commit: str, observed_at: str | None = None,
    impact_document: dict | None = None
) -> dict:
    if not assessment_id.strip():
        raise ValueError("assessment_id is required.")
    impact_by_id = _impact_by_finding_id(impact_document, source_commit)
    if any(item["assessment_id"] == assessment_id for item in register["assessment_history"]):
        raise ValueError(f"Assessment {assessment_id} has already been ingested.")
    timestamp = observed_at or now_iso()
    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("observed_at must include a timezone.")

    for record in register["findings"].values():
        record["latest_observation_status"] = "not_observed_in_latest_assessment"
        record.setdefault("version_correlations", [])
        record.setdefault("verification_candidates", [])

    observed_ids = []
    for finding in vulnerability_result.get("findings", []):
        finding_id = stable_finding_id(finding)
        observed_ids.append(finding_id)
        observation = {
            "assessment_id": assessment_id,
            "source_commit": source_commit or None,
            "observed_at": parsed.isoformat(),
            "severity": finding.get("severity"),
            "scanner_sources": sorted(set(finding.get("scanner_sources") or [])),
            "source_files": sorted(set(finding.get("source_files") or [])),
            "purl": finding.get("purl"),
            "fixed_versions": finding.get("fixed_versions", []),
            "aliases": sorted(set(finding.get("advisory_ids") or [])),
        }
        if finding_id not in register["findings"]:
            register["findings"][finding_id] = {
                "finding_id": finding_id,
                "advisory_id": finding.get("primary_advisory_id") or finding.get("advisory_id"),
                "ecosystem": finding.get("ecosystem"),
                "package_name": finding.get("package_name"),
                "package_version": finding.get("package_version"),
                "disposition": "needs_review",
                "remediation_status": "not_started",
                "first_seen": parsed.isoformat(),
                "last_seen": parsed.isoformat(),
                "latest_observation_status": "observed",
                "observation_history": [],
                "decision_history": [],
                "remediation_history": [],
                "version_correlations": [],
                "verification_candidates": [],
            }
        record = register["findings"][finding_id]
        record.setdefault("version_correlations", [])
        record.setdefault("verification_candidates", [])
        record["last_seen"] = parsed.isoformat()
        record["latest_observation_status"] = "observed"
        record["observation_history"].append(observation)

        impact = impact_by_id.get(finding_id)
        if impact is not None:
            graph_identity = (impact_document or {}).get("graph") or {}
            impact_event = {
                "assessment_id": assessment_id,
                "source_commit": source_commit or None,
                "graph_source_commit": graph_identity.get("source_commit"),
                "status": impact.get("status"),
                "identity_resolution": impact.get("identity_resolution"),
                "maven_identity": impact.get("maven_identity"),
                "impacted_module_count": impact.get("impacted_module_count", 0),
                "module_matches": impact.get("module_matches", []),
                "reason": impact.get("reason"),
            }
            record.setdefault("dependency_impact_history", []).append(impact_event)
            record["dependency_impact"] = impact_event

        # Correlate version changes without merging identities or asserting a fix.
        package = str(finding.get("package_name") or "").strip().lower()
        ecosystem = str(finding.get("ecosystem") or "").strip().lower()
        advisory = str(finding.get("primary_advisory_id") or finding.get("advisory_id") or "").strip().upper()
        version = str(finding.get("package_version") or "UNKNOWN").strip()
        if package and advisory:
            for prior_id, prior in register["findings"].items():
                if prior_id == finding_id:
                    continue
                same_identity = (
                    str(prior.get("package_name") or "").strip().lower() == package
                    and str(prior.get("ecosystem") or "").strip().lower() == ecosystem
                    and str(prior.get("advisory_id") or "").strip().upper() == advisory
                )
                prior_version = str(prior.get("package_version") or "UNKNOWN").strip()
                if same_identity and prior_version != version:
                    prior.setdefault("version_correlations", [])
                    correlation = {
                        "related_finding_id": finding_id,
                        "relation": "same_package_advisory_different_version",
                        "assessment_id": assessment_id,
                        "package_version": version,
                        "review_required": True,
                    }
                    reverse = {
                        "related_finding_id": prior_id,
                        "relation": "same_package_advisory_different_version",
                        "assessment_id": assessment_id,
                        "package_version": prior_version,
                        "review_required": True,
                    }
                    if correlation not in prior["version_correlations"]:
                        prior["version_correlations"].append(correlation)
                    if reverse not in record["version_correlations"]:
                        record["version_correlations"].append(reverse)

    # Absence after retest creates a candidate, never an automatic verification.
    for record in register["findings"].values():
        if record["latest_observation_status"] == "not_observed_in_latest_assessment":
            if record.get("remediation_status") == "retest_pending":
                candidate = {
                    "assessment_id": assessment_id,
                    "source_commit": source_commit or None,
                    "observed_at": parsed.isoformat(),
                    "status": "eligible_for_reviewer_verification",
                }
                if candidate not in record["verification_candidates"]:
                    record["verification_candidates"].append(candidate)
        elif record.get("remediation_status") == "verified":
            record["remediation_history"].append({
                "from": "verified",
                "to": "reopened",
                "rationale": "Finding was observed again in a subsequent assessment.",
                "owner": "EOSA assessment ingestion",
                "recorded_at": parsed.isoformat(),
                "evidence_references": [f"assessment/{assessment_id}"],
            })
            record["remediation_status"] = "reopened"

    register["assessment_history"].append({
        "assessment_id": assessment_id,
        "source_commit": source_commit or None,
        "observed_at": parsed.isoformat(),
        "findings_observed": len(set(observed_ids)),
    })
    register["updated_at"] = now_iso()
    return register


def record_decision(
    register: dict, finding_id: str, disposition: str, rationale: str,
    reviewer: str, evidence_references: list[str], review_by: str | None = None,
    decided_at: str | None = None
) -> dict:
    if disposition not in DISPOSITIONS:
        raise ValueError(f"Unsupported disposition: {disposition}")
    if not rationale.strip() or not reviewer.strip():
        raise ValueError("A non-empty rationale and reviewer are required.")
    if not evidence_references or any(not item.strip() for item in evidence_references):
        raise ValueError("At least one non-empty evidence reference is required.")
    if disposition == "accepted_exception" and not review_by:
        raise ValueError("accepted_exception requires a review_by date.")
    if review_by:
        datetime.strptime(review_by, "%Y-%m-%d")
    record = register["findings"].get(finding_id)
    if record is None:
        raise ValueError(f"Unknown finding ID: {finding_id}")
    previous = record["disposition"]
    if disposition not in DISPOSITION_TRANSITIONS.get(previous, set()):
        raise ValueError(f"Invalid disposition transition: {previous} -> {disposition}")
    timestamp = decided_at or now_iso()
    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("decided_at must include a timezone.")
    event = {
        "from": previous, "to": disposition, "rationale": rationale.strip(),
        "reviewer": reviewer.strip(), "decided_at": parsed.isoformat(),
        "evidence_references": sorted(set(item.strip() for item in evidence_references)),
    }
    if review_by:
        event["review_by"] = review_by
    record["decision_history"].append(event)
    record["disposition"] = disposition
    register["updated_at"] = now_iso()
    return register


def record_remediation(
    register: dict, finding_id: str, status: str, rationale: str,
    owner: str, evidence_references: list[str], recorded_at: str | None = None
) -> dict:
    if status not in REMEDIATION_STATES:
        raise ValueError(f"Unsupported remediation status: {status}")
    if not rationale.strip() or not owner.strip():
        raise ValueError("A non-empty rationale and owner are required.")
    if not evidence_references or any(not item.strip() for item in evidence_references):
        raise ValueError("At least one non-empty evidence reference is required.")
    record = register["findings"].get(finding_id)
    if record is None:
        raise ValueError(f"Unknown finding ID: {finding_id}")
    previous = record["remediation_status"]
    if status not in REMEDIATION_TRANSITIONS.get(previous, set()):
        raise ValueError(f"Invalid remediation transition: {previous} -> {status}")
    timestamp = recorded_at or now_iso()
    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("recorded_at must include a timezone.")
    record["remediation_history"].append({
        "from": previous, "to": status, "rationale": rationale.strip(),
        "owner": owner.strip(), "recorded_at": parsed.isoformat(),
        "evidence_references": sorted(set(item.strip() for item in evidence_references)),
    })
    record["remediation_status"] = status
    register["updated_at"] = now_iso()
    return register


def render_report(register: dict) -> str:
    findings = list(register["findings"].values())
    lines = [
        "# EOSA Finding & Remediation Register", "",
        f"- Product: {register.get('product', 'unknown')}",
        f"- Assessments ingested: {len(register['assessment_history'])}",
        f"- Persistent findings: {len(findings)}",
        f"- Observed in latest assessment: {sum(x['latest_observation_status'] == 'observed' for x in findings)}",
        f"- Not observed in latest assessment (not closed): {sum(x['latest_observation_status'] != 'observed' for x in findings)}", "",
        "| Finding ID | Advisory | Package | Version | Disposition | Remediation | Latest observation |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in sorted(findings, key=lambda x: (x["disposition"], x["finding_id"])):
        values = [
            item["finding_id"], item.get("advisory_id") or "Unknown",
            item.get("package_name") or "Unknown", item.get("package_version") or "UNKNOWN",
            item["disposition"], item["remediation_status"], item["latest_observation_status"],
        ]
        lines.append("| " + " | ".join(str(v).replace("|", "\\|") for v in values) + " |")
    lines += [
        "", "## Register semantics", "",
        "- This register is the persistent customer-owned record; assessment artifacts remain immutable run snapshots.",
        "- Each ingest appends an observation and preserves prior decisions and remediation events.",
        "- A finding absent from a later scan is marked not observed in that assessment; it is never automatically closed or marked remediated.",
        "- Disposition and remediation progress are independent dimensions.",
        "- Evidence references are recorded as supplied; this prototype does not resolve or verify their contents.",
        "- Finding identity is based on ecosystem, package name, exact version and primary advisory ID; scanner provenance and source paths are observation metadata.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    ingest = sub.add_parser("ingest", help="Append an assessment's normalised observations.")
    decide = sub.add_parser("decide", help="Append a reviewer disposition event.")
    remediate = sub.add_parser("remediate", help="Append a remediation progress event.")
    report = sub.add_parser("report", help="Render a Markdown register report.")
    for command in (ingest, decide, remediate, report):
        command.add_argument("--register", required=True)
    ingest.add_argument("--findings", required=True)
    ingest.add_argument("--assessment-id", required=True)
    ingest.add_argument("--source-commit", default="")
    ingest.add_argument("--observed-at")
    for command in (decide, remediate):
        command.add_argument("--finding-id", required=True)
        command.add_argument("--rationale", required=True)
        command.add_argument("--evidence", action="append", required=True)
    decide.add_argument("--disposition", required=True, choices=sorted(DISPOSITIONS))
    decide.add_argument("--reviewer", required=True)
    decide.add_argument("--review-by")
    decide.add_argument("--decided-at")
    remediate.add_argument("--status", required=True, choices=sorted(REMEDIATION_STATES))
    remediate.add_argument("--owner", required=True)
    remediate.add_argument("--recorded-at")
    args = parser.parse_args()

    path = Path(args.register)
    register = load_register(path)
    if args.command == "ingest":
        data = json.loads(Path(args.findings).read_text(encoding="utf-8"))
        ingest_observations(register, data, args.assessment_id, args.source_commit, args.observed_at)
    elif args.command == "decide":
        record_decision(register, args.finding_id, args.disposition, args.rationale,
                        args.reviewer, args.evidence, args.review_by, args.decided_at)
    elif args.command == "remediate":
        record_remediation(register, args.finding_id, args.status, args.rationale,
                           args.owner, args.evidence, args.recorded_at)
    report_text = render_report(register)
    _write(path, register)
    path.with_suffix(".md").write_text(report_text, encoding="utf-8")


if __name__ == "__main__":
    main()
