"""Normalize advisory severity without conflating it with version applicability."""
from __future__ import annotations

from typing import Any


_SEVERITY_ALIASES = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MODERATE": "MODERATE",
    "MEDIUM": "MODERATE",
    "LOW": "LOW",
    "INFORMATIONAL": "INFORMATIONAL",
    "INFO": "INFORMATIONAL",
    "NONE": "INFORMATIONAL",
}


def _cvss_score(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 10.0 else None


def severity_from_advisory(advisory: dict[str, Any]) -> dict[str, Any]:
    """Return a stable severity label and its provenance for an OSV advisory.

    Prefer the database's explicit qualitative severity. Fall back to a numeric
    CVSS base score when one is supplied. A CVSS vector alone is not a score and
    is deliberately not guessed into a qualitative severity.
    """
    database_specific = advisory.get("database_specific")
    if not isinstance(database_specific, dict):
        database_specific = {}

    raw = database_specific.get("severity")
    label = _SEVERITY_ALIASES.get(str(raw or "").strip().upper())
    if label:
        return {
            "severity": label,
            "severity_source": "OSV database_specific.severity",
            "cvss_vector": None,
            "cvss_score": None,
        }

    severity_entries = advisory.get("severity")
    if not isinstance(severity_entries, list):
        severity_entries = []
    vectors = []
    scores = []
    for entry in severity_entries:
        if not isinstance(entry, dict):
            continue
        value = entry.get("score")
        if isinstance(value, str) and value.upper().startswith("CVSS:"):
            vectors.append(value)
        score = _cvss_score(value)
        if score is not None:
            scores.append(score)

    database_cvss = database_specific.get("cvss")
    if isinstance(database_cvss, dict):
        score = _cvss_score(database_cvss.get("score") or database_cvss.get("base_score"))
        if score is not None:
            scores.append(score)
        vector = database_cvss.get("vector") or database_cvss.get("vector_string")
        if isinstance(vector, str) and vector.startswith("CVSS:"):
            vectors.append(vector)

    if scores:
        score = max(scores)
        label = (
            "CRITICAL" if score >= 9.0 else
            "HIGH" if score >= 7.0 else
            "MODERATE" if score >= 4.0 else
            "LOW" if score > 0.0 else
            "INFORMATIONAL"
        )
        return {
            "severity": label,
            "severity_source": "CVSS base score",
            "cvss_vector": vectors[0] if vectors else None,
            "cvss_score": score,
        }

    return {
        "severity": "UNKNOWN",
        "severity_source": "not supplied",
        "cvss_vector": vectors[0] if vectors else None,
        "cvss_score": None,
    }
