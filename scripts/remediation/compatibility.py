"""Compatibility evidence evaluation for remediation candidates.

This module evaluates evidence produced by a authenticated isolated build worker.
It never executes customer build scripts inside the EOSA API process.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

REQUIRED_CHECKS = (
    "advisory_eligibility",
    "ownership",
    "execution_integrity",
    "dependency_resolution",
    "dependency_conflicts",
    "build",
    "unit_tests",
)
OPTIONAL_CHECKS = ("integration_tests", "api_compatibility")
ALLOWED_RESULTS = {"passed", "failed", "not_run", "not_configured", "inconclusive", "no_tests_defined", "passed_with_warnings"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def attach_remediation_patch(result: dict[str, Any], patch: str) -> bool:
    """Attach a patch only when every required compatibility gate passed.

    A warning/inconclusive result is still a valid terminal worker result; it
    simply cannot carry a release-eligible remediation patch.
    """
    if not patch:
        return False
    checks = result.get("checks") or {}
    required_passed = all(
        str((checks.get(name) or {}).get("status") or "").lower() == "passed"
        for name in REQUIRED_CHECKS
    )
    if not required_passed:
        result["remediation_patch_status"] = "withheld"
        result["remediation_patch_reason"] = (
            "A remediation patch is withheld because not every required "
            "compatibility check passed."
        )
        return False
    import hashlib
    patch_bytes = patch.encode("utf-8")
    result["remediation_patch"] = patch
    result["remediation_patch_sha256"] = hashlib.sha256(patch_bytes).hexdigest()
    result["remediation_patch_bytes"] = len(patch_bytes)
    result["remediation_patch_status"] = "captured"
    return True


def evaluate_compatibility(checks: dict[str, Any], *, source_commit: str,
                           candidate_version: str) -> dict[str, Any]:
    """Return a conservative aggregate from worker-supplied check evidence."""
    if not isinstance(checks, dict):
        raise ValueError("checks must be an object")
    if len(source_commit) not in (40, 64) or any(c not in "0123456789abcdefABCDEF" for c in source_commit):
        raise ValueError("source_commit must be a 40- or 64-character hexadecimal commit")
    if not candidate_version or len(candidate_version) > 200:
        raise ValueError("candidate_version is required and must be <= 200 characters")

    normalized: dict[str, dict[str, Any]] = {}
    for name in (*REQUIRED_CHECKS, *OPTIONAL_CHECKS):
        value = checks.get(name)
        if value is None:
            normalized[name] = {"status": "not_run", "summary": "No result supplied", "evidence": []}
            continue
        if not isinstance(value, dict):
            raise ValueError(f"{name} must be an object")
        status = str(value.get("status") or "").lower()
        if status not in ALLOWED_RESULTS:
            raise ValueError(f"{name}.status must be one of {sorted(ALLOWED_RESULTS)}")
        summary = str(value.get("summary") or "").strip()
        evidence = value.get("evidence") or []
        if not isinstance(evidence, list) or len(evidence) > 50 or any(not isinstance(x, str) or len(x) > 2000 for x in evidence):
            raise ValueError(f"{name}.evidence must be an array of at most 50 strings")
        normalized[name] = {"status": status, "summary": summary[:2000], "evidence": evidence}

    required_statuses = [normalized[name]["status"] for name in REQUIRED_CHECKS]
    if "failed" in required_statuses:
        overall = "failed"
    elif any(status in {"not_run", "not_configured", "inconclusive"} for status in required_statuses):
        # Missing or incomplete required evidence must never be downgraded to a warning.
        overall = "inconclusive"
    elif any(status in {"no_tests_defined", "passed_with_warnings"} for status in required_statuses):
        # The build may be sound, but absence/partial coverage of tests is not a test pass.
        overall = "passed_with_warnings"
    else:
        overall = "passed"

    warnings = [
        name for name in REQUIRED_CHECKS
        if normalized[name]["status"] in {"no_tests_defined", "passed_with_warnings"}
    ] + [
        name for name in OPTIONAL_CHECKS
        if normalized[name]["status"] in {"not_run", "not_configured", "inconclusive"}
    ]
    if overall == "passed" and warnings:
        overall = "passed_with_warnings"

    return {
        "status": overall,
        "candidate_version": candidate_version,
        "source_commit": source_commit.lower(),
        "checks": normalized,
        "required_checks": list(REQUIRED_CHECKS),
        "optional_checks": list(OPTIONAL_CHECKS),
        "warnings": warnings,
        "evaluated_at": utc_now(),
        "recommendation_eligible": overall == "passed",
        "recommendation": None,
        "policy": "eosa-compatibility-v1",
    }
