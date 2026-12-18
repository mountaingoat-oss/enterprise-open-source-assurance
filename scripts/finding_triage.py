#!/usr/bin/env python3
"""Create and maintain an evidence-backed vulnerability triage ledger."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


STATES = {
    "needs_review", "applicable", "not_applicable",
    "remediated", "retested", "accepted_exception"
}
TRANSITIONS = {
    "needs_review": {"applicable", "not_applicable"},
    "applicable": {"remediated", "accepted_exception"},
    "not_applicable": {"needs_review"},
    "remediated": {"retested", "applicable"},
    "retested": {"applicable", "accepted_exception"},
    "accepted_exception": {"needs_review", "applicable"},
}


def stable_finding_id(finding: dict) -> str:
    """Return an ID independent of scanner provenance and source-file location."""
    identity = {
        "ecosystem": str(finding.get("ecosystem") or "").strip().lower(),
        "package_name": str(finding.get("package_name") or "").strip(),
        "package_version": str(finding.get("package_version") or "UNKNOWN").strip(),
        "advisory_id": str(finding.get("primary_advisory_id") or finding.get("advisory_id") or "").strip().upper(),
    }
    if not identity["package_name"] and finding.get("purl"):
        identity["purl"] = str(finding["purl"]).strip()
    if not identity["advisory_id"]:
        raise ValueError("Finding has no primary advisory identity; cannot create a stable finding ID.")
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return "EOSA-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20]

def initialise_ledger(vulnerability_result: dict) -> dict:
    records = []
    seen = set()
    for finding in vulnerability_result.get("findings", []):
        finding_id = stable_finding_id(finding)
        if finding_id in seen:
            raise ValueError(f"Duplicate stable finding identity: {finding_id}")
        seen.add(finding_id)
        records.append({
            "finding_id": finding_id,
            "advisory_id": finding.get("primary_advisory_id"),
            "advisory_ids": finding.get("advisory_ids", []),
            "ecosystem": finding.get("ecosystem"),
            "package_name": finding.get("package_name"),
            "package_version": finding.get("package_version"),
            "purl": finding.get("purl"),
            "severity": finding.get("severity"),
            "scanner_sources": finding.get("scanner_sources", []),
            "source_files": finding.get("source_files", []),
            "detection_status": "detected",
            "applicability": "unknown",
            "triage_status": "needs_review",
            "decision_history": [],
        })
    return {
        "schema_version": "0.1",
        "ledger_semantics": (
            "Initial records are unreviewed scanner observations. Decisions are "
            "append-only events; this file is a customer-maintained working ledger."
        ),
        "summary": {"total_findings": len(records), "needs_review": len(records)},
        "findings": records,
    }


def apply_decision(
    ledger: dict,
    finding_id: str,
    new_state: str,
    rationale: str,
    reviewer: str,
    evidence_references: list[str],
    decided_at: str | None = None,
    review_by: str | None = None,
) -> dict:
    if new_state not in STATES:
        raise ValueError(f"Unsupported triage state: {new_state}")
    if not rationale.strip() or not reviewer.strip():
        raise ValueError("A non-empty rationale and reviewer are required.")
    if not evidence_references or any(not ref.strip() for ref in evidence_references):
        raise ValueError("At least one non-empty evidence reference is required.")
    if new_state == "accepted_exception" and not review_by:
        raise ValueError("accepted_exception requires a review_by date.")
    if review_by:
        try:
            datetime.strptime(review_by, "%Y-%m-%d")
        except ValueError as exc:
            raise ValueError("review_by must use YYYY-MM-DD.") from exc

    matches = [item for item in ledger.get("findings", []) if item.get("finding_id") == finding_id]
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one finding with ID {finding_id}; found {len(matches)}.")
    finding = matches[0]
    previous = finding["triage_status"]
    if new_state not in TRANSITIONS.get(previous, set()):
        raise ValueError(f"Invalid triage transition: {previous} -> {new_state}")

    timestamp = decided_at or datetime.now(timezone.utc).isoformat()
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
    except ValueError as exc:
        raise ValueError("decided_at must be an ISO-8601 timestamp with timezone.") from exc

    event = {
        "from_state": previous,
        "to_state": new_state,
        "rationale": rationale.strip(),
        "reviewer": reviewer.strip(),
        "decided_at": parsed.isoformat(),
        "evidence_references": sorted(set(ref.strip() for ref in evidence_references)),
    }
    if review_by:
        event["review_by"] = review_by
    finding["decision_history"].append(event)
    finding["triage_status"] = new_state
    if new_state in {"applicable", "remediated", "retested"}:
        finding["applicability"] = "applicable"
    elif new_state == "not_applicable":
        finding["applicability"] = "not_applicable"
    elif new_state in {"needs_review", "accepted_exception"}:
        finding["applicability"] = "unknown" if new_state == "needs_review" else finding["applicability"]

    counts = {state: 0 for state in STATES}
    for item in ledger["findings"]:
        counts[item["triage_status"]] += 1
    ledger["summary"] = {"total_findings": len(ledger["findings"]), **counts}
    return ledger


def write_initial_ledger(evidence_dir: Path, vulnerability_result: dict) -> dict:
    ledger = initialise_ledger(vulnerability_result)
    (evidence_dir / "finding-triage.json").write_text(
        json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (evidence_dir / "finding-triage.md").write_text(render_markdown(ledger), encoding="utf-8")
    return ledger


def render_markdown(ledger: dict) -> str:
    summary = ledger["summary"]
    lines = [
        "# EOSA Finding Triage Queue", "",
        "This is an initial review queue, not a set of approved security decisions.", "",
        f'- Total findings: **{summary["total_findings"]}**',
        f'- Needs review: **{summary.get("needs_review", 0)}**', "",
        "| Finding ID | Advisory | Package | Version | Severity | Triage status |",
        "|---|---|---|---|---|---|",
    ]
    for item in ledger["findings"]:
        lines.append(
            f'| {item["finding_id"]} | {item.get("advisory_id") or "Unknown"} '
            f'| {(item.get("package_name") or "Unknown").replace("|", "\\|")} '
            f'| {item.get("package_version") or "Unknown"} '
            f'| {item.get("severity") or "Unknown"} | {item["triage_status"]} |'
        )
    lines += [
        "", "## Decision controls", "",
        "- A scanner match remains an observation until a reviewer records a decision.",
        "- Every decision requires a reviewer, rationale, timestamp, and evidence reference.",
        "- Accepted exceptions require a review-by date.",
        "- Remediation and successful retesting are separate states.",
        "- This generated queue is a starting point. Preserve the JSON ledger and its decision history when maintaining triage across assessment runs.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", required=True, help="Path to finding-triage.json")
    parser.add_argument("--finding-id", required=True)
    parser.add_argument("--state", required=True, choices=sorted(STATES))
    parser.add_argument("--rationale", required=True)
    parser.add_argument("--reviewer", required=True)
    parser.add_argument("--evidence", action="append", required=True, help="Evidence reference; repeat as needed")
    parser.add_argument("--decided-at")
    parser.add_argument("--review-by")
    args = parser.parse_args()

    path = Path(args.ledger)
    ledger = json.loads(path.read_text(encoding="utf-8"))
    apply_decision(
        ledger, args.finding_id, args.state, args.rationale, args.reviewer,
        args.evidence, args.decided_at, args.review_by
    )
    path.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path.with_suffix(".md").write_text(render_markdown(ledger), encoding="utf-8")


if __name__ == "__main__":
    main()
