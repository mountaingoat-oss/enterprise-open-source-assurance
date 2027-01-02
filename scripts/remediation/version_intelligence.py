"""Registry-backed upgrade candidate discovery for Maven and npm packages.

This module produces candidate evidence only. It never labels a candidate compatible
or validated; those decisions require application dependency and test evidence.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from scripts.vulnerability_applicability import evaluate_applicability, maven_compare

USER_AGENT = "EOSA-Version-Intelligence/1.0"
DEFAULT_TIMEOUT = 8
MAX_CANDIDATES = 20


class RegistryLookupError(RuntimeError):
    """Registry could not provide authoritative package metadata."""


def _http_json(url: str, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    request = Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    try:
        with urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistryLookupError(str(exc)) from exc
    if not isinstance(payload, dict):
        raise RegistryLookupError("Registry returned a non-object response")
    return payload


def _http_text(url: str, timeout: int = DEFAULT_TIMEOUT) -> str:
    request = Request(url, headers={"Accept": "application/xml,text/plain,*/*", "User-Agent": USER_AGENT})
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.read().decode("utf-8")
    except (HTTPError, URLError, TimeoutError, OSError, UnicodeDecodeError) as exc:
        raise RegistryLookupError(str(exc)) from exc


def _npm_versions(package: dict[str, Any], fetch_json: Callable[[str], dict[str, Any]]) -> list[dict[str, Any]]:
    name = str(package.get("name") or "").strip()
    namespace = str(package.get("namespace") or "").strip()
    if name.startswith("@") and "/" in name:
        registry_name = name
    elif namespace.startswith("@"):
        registry_name = namespace.rstrip("/") + "/" + name.lstrip("/")
    else:
        registry_name = name
    if not registry_name or registry_name.endswith("/"):
        raise RegistryLookupError("npm package name is missing or incomplete")
    # npm's scoped-package endpoint expects the slash encoded in the package name.
    metadata = fetch_json("https://registry.npmjs.org/" + quote(registry_name, safe="@"))
    versions = metadata.get("versions")
    if not isinstance(versions, dict):
        raise RegistryLookupError("npm registry response has no versions map")
    times = metadata.get("time") if isinstance(metadata.get("time"), dict) else {}
    output = []
    for version, document in versions.items():
        if not isinstance(version, str) or not isinstance(document, dict):
            continue
        if document.get("deprecated"):
            deprecated = str(document.get("deprecated"))
        else:
            deprecated = None
        output.append({
            "version": version,
            "published_at": times.get(version),
            "deprecated": deprecated,
            "source": "npm_registry",
        })
    return output


def _maven_versions(
    package: dict[str, Any],
    fetch_json: Callable[[str], dict[str, Any]],
    fetch_text: Callable[[str], str] = _http_text,
) -> list[dict[str, Any]]:
    """Use Maven Central artifact metadata as authoritative version evidence."""
    group = str(package.get("namespace") or "").strip()
    artifact = str(package.get("name") or "").strip()
    if not group or not artifact:
        raise RegistryLookupError("Maven groupId or artifactId is missing")
    metadata_url = (
        "https://repo.maven.apache.org/maven2/"
        + "/".join(quote(part, safe="") for part in group.split("."))
        + "/" + quote(artifact, safe="") + "/maven-metadata.xml"
    )
    try:
        root = ET.fromstring(fetch_text(metadata_url))
    except (ET.ParseError, RegistryLookupError, ValueError) as exc:
        raise RegistryLookupError(f"Maven Central artifact metadata unavailable: {exc}") from exc
    versions_node = root.find("./versioning/versions")
    if versions_node is None:
        raise RegistryLookupError("Maven Central metadata contains no version list")
    versions = [node.text.strip() for node in versions_node.findall("./version") if node.text and node.text.strip()]
    if not versions:
        raise RegistryLookupError("Maven Central metadata contains no published versions")

    # Solr adds publication timestamps only. Its failure cannot invalidate the XML version list.
    timestamps: dict[str, str] = {}
    try:
        query = urlencode({"q": f'g:"{group}" AND a:"{artifact}"', "core": "gav", "rows": "200", "start": "0", "wt": "json"})
        metadata = fetch_json("https://search.maven.org/solrsearch/select?" + query)
        docs = ((metadata.get("response") or {}).get("docs") or [])
        for document in docs if isinstance(docs, list) else []:
            if isinstance(document, dict) and document.get("v") and isinstance(document.get("timestamp"), (int, float)):
                timestamps[str(document["v"]).strip()] = datetime.fromtimestamp(document["timestamp"] / 1000, tz=timezone.utc).isoformat()
    except RegistryLookupError:
        pass
    return [{
        "version": version,
        "published_at": timestamps.get(version),
        "deprecated": None,
        "source": "maven_central",
    } for version in versions]


def _compare(ecosystem: str, left: str, right: str) -> int | None:
    if ecosystem == "maven":
        return maven_compare(left, right)
    if ecosystem == "npm":
        try:
            from semantic_version import Version
            a = Version.coerce(left.lstrip("vV"))
            b = Version.coerce(right.lstrip("vV"))
            return (a > b) - (a < b)
        except (TypeError, ValueError):
            return None
    return None


def _matching_fixed_versions(package: dict[str, Any], advisories: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Extract fixed events from advisory records matching the canonical package identity."""
    ecosystem = str(package.get("ecosystem") or "").lower()
    name = str(package.get("name") or "")
    namespace = str(package.get("namespace") or "")
    full_name = f"{namespace}:{name}" if namespace else name
    npm_name = (name if name.startswith("@") and "/" in name else
                f"{namespace.rstrip('/')}/{name.lstrip('/')}" if ecosystem == "npm" and namespace.startswith("@") else name)
    result: dict[str, list[str]] = {}
    for advisory in advisories:
        if not isinstance(advisory, dict) or not advisory.get("id"):
            continue
        found = []
        for affected in advisory.get("affected") or []:
            identity = affected.get("package") or {}
            affected_name = str(identity.get("name") or "")
            affected_ecosystem = str(identity.get("ecosystem") or "").lower()
            purl = str(identity.get("purl") or "")
            identity_matches = (
                (affected_ecosystem == ecosystem and affected_name in {name, full_name, npm_name})
                or (package.get("purl") and purl == str(package["purl"]).split("@", 1)[0])
            )
            if not identity_matches:
                continue
            for version_range in affected.get("ranges") or []:
                for event in version_range.get("events") or []:
                    fixed = event.get("fixed") if isinstance(event, dict) else None
                    if isinstance(fixed, str) and fixed.strip():
                        found.append(fixed.strip())
        if found:
            result[str(advisory["id"])] = list(dict.fromkeys(found))
    return result


def analyze_version_candidates(
    package: dict[str, Any],
    advisories: list[dict[str, Any]],
    *,
    fetch_json: Callable[[str], dict[str, Any]] = _http_json,
    fetch_text: Callable[[str], str] = _http_text,
    max_candidates: int = MAX_CANDIDATES,
) -> dict[str, Any]:
    """Discover published versions and assess candidates against all supplied advisories."""
    ecosystem = str(package.get("ecosystem") or "").lower()
    if ecosystem not in {"maven", "npm"}:
        return {
            "status": "unsupported_ecosystem",
            "ecosystem": ecosystem,
            "candidates": [],
            "reason": "Version intelligence currently supports Maven and npm.",
        }
    installed = str(package.get("version") or "").strip()
    name = str(package.get("name") or "").strip()
    namespace = str(package.get("namespace") or "").strip()
    full_name = f"{namespace}:{name}" if namespace and name else name
    npm_name = f"{namespace}/{name}" if namespace and name else name
    if not installed:
        return {"status": "requires_identity_review", "ecosystem": ecosystem, "candidates": [],
                "reason": "Installed package version is missing."}
    fixed_by_advisory = _matching_fixed_versions(package, advisories)
    try:
        releases = _maven_versions(package, fetch_json, fetch_text) if ecosystem == "maven" else _npm_versions(package, fetch_json)
    except RegistryLookupError as exc:
        return {
            "status": "registry_unavailable",
            "ecosystem": ecosystem,
            "registry_status": "unavailable",
            "fixed_versions_by_advisory": fixed_by_advisory,
            "candidates": [],
            "reason": f"Registry metadata could not be retrieved: {exc}",
        }

    release_by_version = {item["version"]: item for item in releases}
    candidate_versions = set(release_by_version)
    for versions in fixed_by_advisory.values():
        candidate_versions.update(versions)

    ordered = []
    for version in candidate_versions:
        comparison = _compare(ecosystem, version, installed)
        if comparison is None or comparison <= 0:
            continue
        ordered.append(version)
    ordered.sort(key=lambda value: _VersionSortKey(value, ecosystem))

    candidates = []
    for version in ordered:
        release = release_by_version.get(version)
        advisory_results = []
        for advisory in advisories:
            if not isinstance(advisory, dict) or not advisory.get("id"):
                continue
            candidate_package = dict(package, version=version)
            assessment = evaluate_applicability(candidate_package, advisory)
            advisory_results.append({
                "advisory_id": str(advisory["id"]),
                "version_status": assessment.get("version_status", "range_undetermined"),
                "reason": assessment.get("assessment_reason"),
            })
        unresolved = [item for item in advisory_results if item["version_status"] not in {"not_affected", "not_listed_as_affected"}]
        fixed_clear = bool(advisory_results) and not unresolved
        candidates.append({
            "version": version,
            "published": release is not None,
            "published_at": release.get("published_at") if release else None,
            "deprecated": release.get("deprecated") if release else None,
            "registry_source": release.get("source") if release else "osv_fixed_event",
            "security_status": "clears_known_advisory_ranges" if fixed_clear else "not_proven_clear",
            "advisory_assessments": advisory_results,
            "compatibility_status": "not_assessed",
            "recommendation_status": "candidate_only" if fixed_clear and release else "requires_review",
            "release_channel": _release_channel(version, ecosystem) if release else "unknown",
            "compatibility_evidence": "not_available",
        })

    # Rank using observable security, publication, stability and upgrade-impact evidence.
    candidates.sort(key=lambda item: (
        *_rank_candidate(item, installed),
        _VersionSortKey(item["version"], ecosystem),
    ))
    ranked = []
    for index, candidate in enumerate(candidates, start=1):
        item = dict(candidate)
        item["rank"] = index
        item["selection_factors"] = {
            "security": item["security_status"],
            "publication": "registry_confirmed" if item["published"] else "osv_fixed_event_only",
            "release_channel": item["release_channel"],
            "deprecated": bool(item.get("deprecated")),
            "major_upgrade": _major_version(installed) != _major_version(item["version"]),
            "compatibility": "not_assessed",
        }
        item["selection_rationale"] = (
            "Eligible candidate. Ranking prioritizes advisory clearance, confirmed registry publication, stable/non-deprecated releases and lower upgrade impact; ascending version order breaks ties. Compatibility remains unassessed."
            if item["recommendation_status"] == "candidate_only"
            else "Requires review because security clearance or registry publication is unconfirmed."
        )
        ranked.append(item)
    candidates = ranked[:max(1, min(int(max_candidates), MAX_CANDIDATES))]
    preferred = next((item for item in candidates if item["recommendation_status"] == "candidate_only"), None)

    # A last_affected boundary is not a fixed version. Surface that distinction
    # when the registry has no newer published release.
    latest_published = None
    for release in releases:
        version = release.get("version")
        if isinstance(version, str) and (
            latest_published is None or _compare(ecosystem, version, latest_published) == 1
        ):
            latest_published = version
    advisory_boundaries = []
    has_fixed_event = False
    has_last_affected_event = False
    for advisory in advisories:
        for affected in advisory.get("affected") or []:
            identity = affected.get("package") or {}
            affected_name = str(identity.get("name") or "")
            affected_ecosystem = str(identity.get("ecosystem") or "").lower()
            if affected_ecosystem != ecosystem or affected_name not in {name, full_name, npm_name}:
                continue
            for version_range in affected.get("ranges") or []:
                for event in version_range.get("events") or []:
                    if not isinstance(event, dict):
                        continue
                    for event_name in ("fixed", "last_affected"):
                        boundary = event.get(event_name)
                        if isinstance(boundary, str) and boundary.strip():
                            advisory_boundaries.append({
                                "advisory_id": str(advisory.get("id")),
                                "event": event_name,
                                "version": boundary.strip(),
                            })
                            if event_name == "fixed":
                                has_fixed_event = True
                            else:
                                has_last_affected_event = True
    comparison_to_installed = _compare(ecosystem, latest_published, installed) if latest_published else None
    no_newer_release = latest_published is None or comparison_to_installed in {-1, 0}
    upstream_fix_unavailable = (
        not candidates and no_newer_release and not has_fixed_event and has_last_affected_event
    )
    discovery_outcome = (
        "upstream_fix_unavailable" if upstream_fix_unavailable
        else "no_safe_published_candidate" if not preferred
        else "candidate_available"
    )
    if upstream_fix_unavailable:
        reason = (
            f"No vendor-fixed version is currently published. The latest published "
            f"version is {latest_published or 'unknown'}, which is not newer than "
            f"the installed version {installed}. OSV supplies a last_affected boundary, "
            "not a fixed version. Keep the package affected and monitor upstream."
        )
    elif not preferred:
        reason = (
            "No newer published candidate has proven clearance across all supplied "
            "advisory ranges. This does not establish that no future fix will be released."
        )
    else:
        reason = (
            "A provisional published candidate is available. Compatibility and "
            "application validation are still required before recommendation."
        )
    return {
        "status": "completed" if candidates else "no_upgrade_candidates",
        "discovery_outcome": discovery_outcome,
        "latest_published_version": latest_published,
        "advisory_boundaries": advisory_boundaries,
        "ecosystem": ecosystem,
        "installed_version": installed,
        "registry_status": "available",
        "registry_release_count": len(releases),
        "fixed_versions_by_advisory": fixed_by_advisory,
        "candidates": candidates,
        "preferred_version": preferred["version"] if preferred else None,
        "preferred_version_status": "provisional" if preferred else "none",
        "selection_strategy": "Evidence-first ranking; lower upgrade impact; ascending version order as the tie-breaker.",
        "selection_rationale": (
            f"Selected {preferred['version']} as the first eligible published candidate. "
            "Candidates are ranked by advisory clearance, registry publication, release stability/deprecation and upgrade impact; "
            "ascending version order breaks ties. This favors the lowest version within an otherwise equal evidence tier. "
            "Compatibility remains unassessed."
            if preferred else reason
        ),
        "recommended_version": None,
        "reason": reason,
    }


def _release_channel(version: str, ecosystem: str) -> str:
    """Classify obvious prerelease versions without guessing unknown vendor semantics."""
    if ecosystem == "npm":
        try:
            from semantic_version import Version
            parsed = Version.coerce(version.lstrip("vV"))
            return "prerelease" if parsed.prerelease else "stable"
        except (TypeError, ValueError):
            return "unknown"
    if re.search(r"(?i)(snapshot|alpha|beta|milestone|\brc\d*\b|\bcr\d*\b)", version):
        return "prerelease"
    return "stable"

def _major_version(version: str) -> int | None:
    match = re.match(r"^[vV]?(\d+)", version)
    return int(match.group(1)) if match else None

def _rank_candidate(candidate: dict[str, Any], installed: str) -> tuple[int, int, int, int]:
    security_rank = 0 if candidate["security_status"] == "clears_known_advisory_ranges" else 1
    publication_rank = 0 if candidate["published"] else 1
    stability_rank = 0 if candidate["release_channel"] == "stable" else (1 if candidate["release_channel"] == "unknown" else 2)
    deprecated_rank = 1 if candidate.get("deprecated") else 0
    old_major, new_major = _major_version(installed), _major_version(candidate["version"])
    upgrade_impact = 0 if old_major is not None and new_major == old_major else (1 if old_major is not None and new_major is not None else 2)
    return security_rank, publication_rank, stability_rank + deprecated_rank, upgrade_impact

class _VersionSortKey:
    """Comparable wrapper using ecosystem-aware version ordering."""
    def __init__(self, value: str, ecosystem: str):
        self.value = value
        self.ecosystem = ecosystem

    def __lt__(self, other: "_VersionSortKey") -> bool:
        result = _compare(self.ecosystem, self.value, other.value)
        if result is None:
            return self.value < other.value
        return result < 0
