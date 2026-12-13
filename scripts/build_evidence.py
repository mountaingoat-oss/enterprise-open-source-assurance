#!/usr/bin/env python3
"""Build a schema-validated evidence manifest and assessment summary."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from jsonschema import Draft202012Validator


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def parse_tool_versions(path: Path) -> dict[str, str]:
    versions = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" not in line:
            continue
        name, version = line.split("=", 1)
        versions[name.strip()] = version.strip()
    required = ("Gitleaks", "OSV-Scanner", "Syft", "Go", "Python")
    missing = [name for name in required if not versions.get(name)]
    if missing:
        raise ValueError(f"Tool version evidence is missing: {', '.join(missing)}")
    return versions


def count_gitleaks_findings(data) -> int:
    return len(data) if isinstance(data, list) else 0


def count_osv_groups(data) -> int:
    count = 0
    if isinstance(data, dict):
        for result in data.get("results", []):
            for package in result.get("packages", []):
                count += len(package.get("groups", []))
    return count


def count_sbom_components(data) -> int:
    components = data.get("components", []) if isinstance(data, dict) else []
    return len(components) if isinstance(components, list) else 0


def build(args) -> tuple[dict, str]:
    evidence_dir = Path(args.evidence_dir).resolve()
    evidence_dir.mkdir(parents=True, exist_ok=True)
    required = (
        "gitleaks.json", "osv.json", "sbom.cdx.json",
        "tool-versions.txt", "source-commit.txt", "started-at.txt",
        "osv-status.txt"
    )
    for name in required:
        if not (evidence_dir / name).is_file():
            raise FileNotFoundError(f"Required evidence file is missing: {name}")

    versions = parse_tool_versions(evidence_dir / "tool-versions.txt")
    started_text = (evidence_dir / "started-at.txt").read_text(encoding="utf-8").strip()
    try:
        started_at = datetime.fromisoformat(started_text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("started-at.txt must contain an ISO-8601 timestamp") from exc
    finished_at = datetime.now(timezone.utc)

    manifest = {
        "schema_version": "0.1",
        "assessment_id": str(args.assessment_id),
        "product": {
            "profile_id": "apache-nifi",
            "name": "Apache NiFi",
            "release_version": None
        },
        "target": {
            "repository": f"https://github.com/{args.repository}",
            "requested_ref": args.requested_ref,
            "resolved_commit": args.commit,
            "image": None,
            "image_digest": None
        },
        "execution": {
            "started_at": started_at.isoformat(),
            "finished_at": finished_at.isoformat(),
            "executor": "GitHub Actions",
            "run_url": args.run_url
        },
        "policy": {
            "policy_version": args.policy_version,
            "policy_digest": None
        },
        "tools": [
            {"name": name, "version": version, "configuration_digest": None}
            for name, version in versions.items()
        ],
        "evidence": [],
        "signature": None,
        "assessment_limits": [
            "Source checkout was inspected; project build scripts and application code were not executed.",
            "Secret detection and dependency matching are automated observations and may include false positives or miss findings.",
            "Dependency coverage depends on manifests and lockfiles recognised by the selected scanner versions.",
            "Licence compatibility, runtime behaviour, deployment security, and vulnerability applicability were not assessed.",
            "No claim of CVE-free or secure status is made by this assessment."
        ]
    }

    for name in required:
        path = evidence_dir / name
        manifest["evidence"].append({
            "path": name,
            "media_type": "text/plain" if name.endswith(".txt") else "application/json",
            "sha256": sha256_file(path),
            "description": f"Assessment evidence: {name}"
        })

    schema = json.loads(Path(args.schema).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    errors = sorted(
        Draft202012Validator(schema).iter_errors(manifest),
        key=lambda error: list(error.path)
    )
    if errors:
        details = "; ".join(f"{list(error.path)}: {error.message}" for error in errors)
        raise ValueError(f"Manifest does not satisfy schema: {details}")

    gitleaks = load_json(evidence_dir / "gitleaks.json")
    osv = load_json(evidence_dir / "osv.json")
    sbom = load_json(evidence_dir / "sbom.cdx.json")
    osv_status = (evidence_dir / "osv-status.txt").read_text(encoding="utf-8").strip()

    report = f"""# Apache NiFi Assurance Assessment

## Assessment identity

- Assessment ID: {args.assessment_id}
- Repository: {args.repository}
- Requested ref: {args.requested_ref}
- Resolved commit: {args.commit}
- Policy: {args.policy_version}
- Execution: [GitHub Actions run]({args.run_url})

## Toolchain

| Tool | Installed version |
|---|---|
{chr(10).join(f"| {name} | {version} |" for name, version in versions.items())}

## Automated observations

| Check | Result |
|---|---:|
| Gitleaks secret findings | {count_gitleaks_findings(gitleaks)} |
| OSV vulnerability groups | {count_osv_groups(osv)} |
| OSV scan status | {osv_status} |
| SBOM components | {count_sbom_components(sbom)} |

These are raw tool-output counts, not confirmed vulnerabilities, exploitable issues, or policy violations. Findings require triage and applicability review. An OSV status of completed-no-supported-packages-detected means this run did not produce a dependency match set; it must not be interpreted as a clean dependency scan.

## Evidence

{chr(10).join(f"- {name}" for name in required)}
- manifest.json
- assessment-report.md

The manifest contains SHA-256 digests for the raw evidence files. Hashes support integrity checking; they do not prove scanner correctness or assessment completeness.

## Scope limitations

"""
    report += "".join(f"- {limit}\n" for limit in manifest["assessment_limits"])
    (evidence_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    (evidence_dir / "assessment-report.md").write_text(report, encoding="utf-8")
    return manifest, report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--schema", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--requested-ref", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--assessment-id", required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--policy-version", required=True)
    args = parser.parse_args()

    if len(args.commit) not in (40, 64) or any(
        c not in "0123456789abcdefABCDEF" for c in args.commit
    ):
        parser.error("--commit must be a 40- or 64-character hexadecimal object ID")
    if not args.repository or "/" not in args.repository:
        parser.error("--repository must be owner/name")
    if urlparse(args.run_url).scheme != "https":
        parser.error("--run-url must be HTTPS")

    try:
        manifest, _ = build(args)
    except Exception as exc:
        print(f"Evidence generation failed: {exc}", file=sys.stderr)
        return 1

    print(f"Validated manifest with {len(manifest['evidence'])} evidence files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
