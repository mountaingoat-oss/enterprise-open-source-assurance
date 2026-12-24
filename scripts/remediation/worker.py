"""Disposable EOSA compatibility worker.

Runs only inside a Kubernetes Job created by the trusted dispatcher. It checks out
an immutable public source revision, applies one candidate update, executes the
project toolchain, generates a fresh SBOM, queries OSV, and submits evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import time
from pathlib import Path
from urllib.parse import quote
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def _run(command: list[str], cwd: Path, timeout: int = 1800) -> dict:
    try:
        result = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout, check=False,
                                env={**os.environ, "CI": "true", "MAVEN_OPTS": "-Xmx2g"})
        return {"returncode": result.returncode, "output": result.stdout[-30000:]}
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        return {"returncode": 124, "output": str(output)[-30000:] + "\nCommand timed out"}


def _check(status: str, summary: str, evidence: list[str] | None = None) -> dict:
    return {"status": status, "summary": summary[:2000], "evidence": (evidence or [])[:50]}


def _http_json(url: str, payload: dict) -> dict:
    request = Request(url, data=json.dumps(payload).encode(), headers={
        "Content-Type": "application/json", "Accept": "application/json",
        "User-Agent": "EOSA-Compatibility-Worker/1.0"})
    with urlopen(request, timeout=20) as response:
        value = json.loads(response.read().decode())
    if not isinstance(value, dict):
        raise ValueError("Expected JSON object")
    return value


def _api_submit(api_url: str, job_id: str, token: str, payload: dict) -> None:
    request = Request(api_url.rstrip("/") + "/api/internal/compatibility/jobs/" + job_id + "/results",
                      data=json.dumps(payload).encode(), method="POST", headers={
        "Content-Type": "application/json", "Authorization": "Bearer " + token})
    with urlopen(request, timeout=60) as response:
        response.read()


def _safe_repo(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value):
        raise ValueError("source_repository must be owner/repository")
    allowed = {x.strip() for x in os.environ.get("EOSA_ALLOWED_SOURCE_REPOSITORIES", "").split(",") if x.strip()}
    if not allowed or value not in allowed:
        raise ValueError("Source repository is not in EOSA_ALLOWED_SOURCE_REPOSITORIES")
    return value


def _validated_version(version: str) -> str:
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,199}", version):
        raise ValueError("Candidate version contains unsupported characters")
    return version


def _update_maven(root: Path, package: dict, version: str, dependency_context: dict) -> tuple[dict, dict]:
    """Safely update one unambiguous Maven version property after downgrade checks."""
    from scripts.vulnerability_applicability import maven_compare
    group, artifact = package.get("namespace"), package.get("name")
    version = _validated_version(version)
    selected_modules = _selected_maven_modules(root, dependency_context)
    canonical_purl = str(package.get("purl") or "")
    if canonical_purl != str(dependency_context.get("purl") or ""):
        raise RuntimeError("Worker package PURL does not match canonical inventory dependency context")
    if not group or not artifact or not re.fullmatch(r"[A-Za-z0-9_.-]+", str(group)) or not re.fullmatch(r"[A-Za-z0-9_.-]+", str(artifact)):
        raise ValueError("Maven package is missing groupId or artifactId")
    matches = []
    for pom in root.rglob("pom.xml"):
        if "target" in pom.parts: continue
        try: project = ET.parse(pom).getroot()
        except ET.ParseError as exc: raise RuntimeError(f"Cannot safely inspect Maven POM {pom.relative_to(root)}: {exc}") from exc
        props = next((x for x in project if x.tag.rsplit("}", 1)[-1] == "properties"), None)
        property_values = {x.tag.rsplit("}", 1)[-1]: (x.text or "").strip() for x in props} if props is not None else {}
        for parent in project.iter():
            if parent.tag.rsplit("}", 1)[-1] != "dependencies": continue
            for dep in parent:
                if dep.tag.rsplit("}", 1)[-1] != "dependency": continue
                fields = {x.tag.rsplit("}", 1)[-1]: (x.text or "").strip() for x in dep}
                if fields.get("groupId") != group or fields.get("artifactId") != artifact: continue
                raw = fields.get("version", "")
                ref = re.fullmatch(r"\$\{([A-Za-z0-9_.-]+)\}", raw)
                if ref:
                    prop = ref.group(1); current = property_values.get(prop, "")
                    if not current: raise RuntimeError("Maven property " + prop + " is unresolved in " + str(pom.relative_to(root)))
                    matches.append({"pom": pom, "property": prop, "current": current})
                elif raw: matches.append({"pom": pom, "property": None, "current": raw})
    if not matches: raise RuntimeError(f"No explicit Maven declaration for {group}:{artifact} was found; refusing an unscoped override")
    versions = {x["current"] for x in matches}
    if len(versions) != 1: raise RuntimeError(f"Multiple Maven declarations for {group}:{artifact} have different versions {sorted(versions)}; module-scoped resolution is required")
    current = next(iter(versions)); comparison = maven_compare(version, current)
    if comparison is None: raise RuntimeError(f"Cannot compare candidate {version} with declared Maven version {current}; refusing an unverified update")
    if comparison <= 0: raise RuntimeError(f"Candidate {version} is not newer than the declared Maven version {current}; refusing a downgrade or no-op")
    properties = {x["property"] for x in matches}
    if None in properties or len(properties) != 1: raise RuntimeError(f"Maven declaration for {group}:{artifact} is not backed by one unambiguous property; refusing a broad dependency rewrite")
    prop = next(iter(properties)); pom_files = {x["pom"] for x in matches}
    if len(pom_files) != 1: raise RuntimeError(f"Maven property {prop} is declared across multiple POMs; refusing an ambiguous update")
    pom = next(iter(pom_files)); source = pom.read_text()
    pattern = re.compile(r"(<" + re.escape(prop) + r">)\s*" + re.escape(current) + r"\s*(</" + re.escape(prop) + r">)")
    updated_source, count = pattern.subn(lambda m: m.group(1) + version + m.group(2), source, count=1)
    if count != 1: raise RuntimeError(f"Could not safely locate exact Maven property {prop} in {pom.relative_to(root)}")
    pom.write_text(updated_source)
    update = {"returncode": 0, "output": f"Updated {pom.relative_to(root)} property {prop}: {current} -> {version}"}
    changed = _run(["git", "status", "--porcelain"], root, 30)
    if not changed["output"].strip(): raise RuntimeError("Maven property update produced no source changes")
    return update, {"maven_declaration": {"pom": str(pom.relative_to(root)), "property": prop, "previous_version": current, "candidate_version": version}, "canonical_dependency_context": {"package_id": dependency_context.get("package_id"), "purl": canonical_purl, "selected_modules": [item["module_path"] for item in selected_modules]}}

def _selected_maven_modules(root: Path, dependency_context: dict) -> list[dict]:
    """Validate canonical selected paths and resolve their reactor module POMs."""
    if not isinstance(dependency_context, dict):
        raise RuntimeError("Canonical dependency context is missing")
    package_id = dependency_context.get("package_id")
    package_purl = dependency_context.get("purl")
    paths = dependency_context.get("selected_paths") or []
    if not package_id or not package_purl or not paths:
        raise RuntimeError("Canonical dependency context lacks package identity or selected paths")
    modules = {}
    for path in paths:
        nodes = path.get("nodes") or []
        if not any(node.get("purl") == package_purl for node in nodes):
            raise RuntimeError("Selected dependency path does not contain the canonical package PURL")
        module_path = str(path.get("module_path") or "").strip()
        relative = Path(module_path)
        if not module_path or relative.is_absolute() or ".." in relative.parts:
            raise RuntimeError("Canonical module path is missing or unsafe")
        pom = (root / relative / "pom.xml").resolve()
        if root.resolve() not in pom.parents or not pom.is_file():
            raise RuntimeError("Selected module POM is unavailable: " + module_path)
        modules[module_path] = {"module_path": module_path, "module_id": path.get("module_id"),
                                "module_name": path.get("module_name"), "pom": str(pom)}
    return list(modules.values())

def _maven_module_snapshot(root: Path, modules: list[dict]) -> tuple[dict, dict]:
    snapshots, logs = {}, []
    for module in modules:
        result = _run(["mvn", "-B", "-ntp", "-f", module["pom"], "dependency:tree", "-Dverbose"], root, 1200)
        logs.append({"module_path": module["module_path"], "returncode": result["returncode"], "output": result["output"][-12000:]})
        if result["returncode"] != 0:
            raise RuntimeError("Maven dependency resolution failed for " + module["module_path"] + ": " + result["output"][-2000:])
        components = _maven_components_from_tree(result["output"])
        snapshots[module["module_path"]] = {"components": sorted({item["purl"]: item["version"] for item in components}.items())}
    return snapshots, {"modules": logs}

def _diff_maven_snapshots(original: dict, candidate: dict) -> dict:
    changes = {}
    for module_path in sorted(set(original) | set(candidate)):
        before = dict(original.get(module_path, {}).get("components", []))
        after = dict(candidate.get(module_path, {}).get("components", []))
        changes[module_path] = {
            "added": [{"purl": key, "version": after[key]} for key in sorted(after.keys() - before.keys())],
            "removed": [{"purl": key, "version": before[key]} for key in sorted(before.keys() - after.keys())],
            "version_changes": [{"purl": key, "from": before[key], "to": after[key]} for key in sorted(before.keys() & after.keys()) if before[key] != after[key]]
        }
    return changes

def _update_npm(root: Path, package: dict, version: str) -> dict:
    name = package.get("name")
    namespace = package.get("namespace")
    if namespace and str(namespace).startswith("@") and name and not str(name).startswith("@"):
        name = str(namespace).rstrip("/") + "/" + str(name).lstrip("/")
    version = _validated_version(version)
    if not name or not re.fullmatch(r"(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+", str(name)):
        raise ValueError("npm package name is missing or invalid")
    manifest = root / "package.json"
    if not manifest.is_file():
        raise RuntimeError("No root package.json found; workspace-specific npm update requires explicit module targeting")
    document = json.loads(manifest.read_text())
    dependency_sections = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    found = any(name in (document.get(section) or {}) for section in dependency_sections)
    if found:
        update = _run(["npm", "install", "--package-lock-only", "--ignore-scripts",
                       "--save-exact", f"{name}@{version}"], root, 900)
    else:
        overrides = document.setdefault("overrides", {})
        overrides[name] = version
        manifest.write_text(json.dumps(document, indent=2) + "\n")
        update = _run(["npm", "install", "--package-lock-only", "--ignore-scripts"], root, 900)
    if update["returncode"] != 0:
        raise RuntimeError("npm candidate update failed: " + update["output"][-3000:])
    return update


def _maven_components_from_tree(output: str) -> list[dict]:
    """Convert resolved Maven dependency-tree coordinates into CycloneDX components."""
    components, seen = [], set()
    for line in output.splitlines():
        value = line.split("[INFO]", 1)[-1].strip()
        value = value.lstrip("|+\\\\- ").strip()
        value = value.split(" (", 1)[0].strip()
        parts = value.split(":")
        if len(parts) == 5:
            group, artifact, _kind, version, _scope = parts
        elif len(parts) == 6:
            group, artifact, _kind, _classifier, version, _scope = parts
        else:
            continue
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", group) or not re.fullmatch(r"[A-Za-z0-9_.-]+", artifact):
            continue
        if not version or version.startswith("omitted"):
            continue
        purl = "pkg:maven/" + quote(group, safe="") + "/" + quote(artifact, safe="") + "@" + quote(version, safe=".+-_")
        if purl in seen:
            continue
        seen.add(purl)
        components.append({"type":"library","name":artifact,"version":version,
                           "purl":purl,"bom-ref":purl,"scope":"required"})
    return components


def _fresh_sbom(root: Path, output: Path, extra_components: list[dict] | None = None) -> tuple[dict, dict]:
    result = _run(["syft", "dir:" + str(root), "-o", "cyclonedx-json=" + str(output)], root, 900)
    if result["returncode"] != 0 or not output.is_file():
        raise RuntimeError("Syft SBOM generation failed: " + result["output"][-3000:])
    raw = output.read_bytes()
    sbom = json.loads(raw)
    components = sbom.get("components") or []
    known = {item.get("purl") for item in components if isinstance(item, dict) and item.get("purl")}
    for component in extra_components or []:
        if component.get("purl") not in known:
            components.append(component)
            known.add(component.get("purl"))
    sbom["components"] = components
    raw = json.dumps(sbom, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    output.write_bytes(raw)
    return sbom, {"file": output.name, "sha256": hashlib.sha256(raw).hexdigest(),
                  "component_count": len(components), "format": "CycloneDX JSON"}


def _osv_reassess(components: list[dict]) -> tuple[dict, dict]:
    findings, queries, skipped, errors = [], [], 0, []
    total_matches = 0
    for component in components:
        purl, version = component.get("purl"), component.get("version")
        if not purl or not version:
            skipped += 1
            continue
        queries.append({"package": {"purl": purl}, "version": version})
    if len(queries) > 5000:
        return {"queried_components": 0, "skipped_components": skipped,
                "vulnerability_matches": [], "errors": ["SBOM exceeds the 5000-component OSV query safety limit"]}, \
               _check("inconclusive", "SBOM exceeds the configured OSV query safety limit.")
    queried = 0
    for offset in range(0, len(queries), 100):
        batch = queries[offset:offset + 100]
        try:
            response = _http_json("https://api.osv.dev/v1/querybatch", {"queries": batch})
            results = response.get("results")
            if not isinstance(results, list) or len(results) != len(batch):
                raise ValueError("OSV querybatch response count did not match request count")
            queried += len(batch)
            for query, result in zip(batch, results):
                for vuln in (result or {}).get("vulns") or []:
                    total_matches += 1
                    if len(findings) < 1000:
                        findings.append({"purl": query["package"]["purl"],
                                     "version": query["version"], "id": vuln.get("id"),
                                     "modified": vuln.get("modified")})
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
            errors.append(str(exc)[:500])
    report = {"queried_components": queried, "skipped_components": skipped,
              "vulnerability_matches": findings, "vulnerability_match_count": total_matches,
              "matches_truncated": total_matches > len(findings), "errors": errors}
    if errors:
        check = _check("inconclusive", f"OSV reassessment had {len(errors)} batch errors; {queried} components queried.")
    elif findings:
        check = _check("failed", f"Fresh OSV reassessment found {total_matches} vulnerability matches.")
    elif queried == 0:
        check = _check("inconclusive", "No versioned PURL components were available for OSV queries.")
    else:
        check = _check("passed", f"No OSV matches returned for {queried} queried components; {skipped} components lacked a versioned PURL.")
    return report, check

def execute(job: dict) -> dict:
    job_id, candidate = job["job_id"], job["candidate_version"]
    source_commit = job["source_commit"]
    repository = _safe_repo(job["source_repository"])
    package = job["package"]
    ecosystem = str(package.get("ecosystem") or package.get("type") or "").lower()
    checks: dict[str, dict] = {}
    resolved_components: list[dict] = []
    evidence: dict = {"source_repository": repository, "source_commit": source_commit,
                      "candidate_version": candidate, "ecosystem": ecosystem}
    with tempfile.TemporaryDirectory(prefix="eosa-compat-") as temporary:
        root = Path(temporary) / "source"
        clone = _run(["git", "clone", "--no-checkout", "--depth", "1",
                      "https://github.com/" + repository + ".git", str(root)], Path(temporary), 600)
        if clone["returncode"] != 0:
            raise RuntimeError("Source checkout failed: " + clone["output"][-3000:])
        checkout = _run(["git", "fetch", "--depth", "1", "origin", source_commit], root, 600)
        if checkout["returncode"] != 0:
            raise RuntimeError("Pinned source commit could not be fetched: " + checkout["output"][-3000:])
        checkout = _run(["git", "checkout", "--detach", source_commit], root, 120)
        if checkout["returncode"] != 0:
            raise RuntimeError("Pinned source checkout failed")
        actual = _run(["git", "rev-parse", "HEAD"], root, 30)["output"].strip()
        if actual.lower() != source_commit.lower():
            raise RuntimeError("Checked-out commit does not match assessment source commit")
        evidence["checked_out_commit"] = actual

        if ecosystem in {"maven", "mvn"} or str(package.get("purl") or "").startswith("pkg:maven/"):
            update, declaration = _update_maven(root, package, candidate)
            evidence["candidate_update"] = update["output"][-10000:]
            evidence.update(declaration)
            resolution = _run(["mvn", "-B", "-ntp", "dependency:tree", "-Dverbose"], root, 1200)
            resolved_components = _maven_components_from_tree(resolution["output"])
            evidence["maven_resolved_component_count"] = len(resolved_components)
            checks["dependency_resolution"] = _check("passed" if resolution["returncode"] == 0 else "failed",
                "Maven dependency tree completed." if resolution["returncode"] == 0 else "Maven dependency resolution failed.",
                [resolution["output"][-5000:]])
            conflict_markers = ("omitted for conflict", "version conflict")
            conflict_seen = any(marker in resolution["output"].lower() for marker in conflict_markers)
            conflict_status = ("failed" if resolution["returncode"] != 0 else
                               "inconclusive" if conflict_seen else "passed")
            checks["dependency_conflicts"] = _check(conflict_status,
                "Maven dependency tree reported dependency conflict/mediation markers; manual review is required."
                if conflict_seen else ("Maven dependency tree completed." if resolution["returncode"] == 0
                                       else "Maven dependency tree failed."),
                [resolution["output"][-5000:]])
            build = _run(["mvn", "-B", "-ntp", "-DskipTests", "package"], root, 2400)
            checks["build"] = _check("passed" if build["returncode"] == 0 else "failed",
                "Maven package build completed." if build["returncode"] == 0 else "Maven package build failed.",
                [build["output"][-10000:]])
            tests = _run(["mvn", "-B", "-ntp", "test"], root, 2400)
            reports = list(root.glob("**/target/surefire-reports/TEST-*.xml"))
            test_status = "passed" if tests["returncode"] == 0 and reports else ("not_configured" if tests["returncode"] == 0 else "failed")
            checks["unit_tests"] = _check(test_status,
                f"Maven test command returned {tests['returncode']}; {len(reports)} Surefire report files found.",
                [tests["output"][-10000:]])
        elif ecosystem == "npm" or str(package.get("purl") or "").startswith("pkg:npm/"):
            update = _update_npm(root, package, candidate)
            evidence["candidate_update"] = update["output"][-10000:]
            install = _run(["npm", "ci", "--ignore-scripts"], root, 1800)
            checks["dependency_resolution"] = _check("passed" if install["returncode"] == 0 else "failed",
                "npm ci completed." if install["returncode"] == 0 else "npm dependency installation failed.",
                [install["output"][-10000:]])
            checks["dependency_conflicts"] = _check("passed" if install["returncode"] == 0 else "failed",
                "npm lockfile installation completed; npm reported no fatal resolution error.",
                [install["output"][-5000:]])
            manifest = json.loads((root / "package.json").read_text())
            scripts = manifest.get("scripts") or {}
            build = _run(["npm", "run", "build", "--if-present"], root, 2400)
            checks["build"] = _check(("passed" if build["returncode"] == 0 else "failed") if "build" in scripts else "not_configured",
                "npm build script completed." if "build" in scripts and build["returncode"] == 0 else ("npm build failed." if "build" in scripts else "No build script is configured."),
                [build["output"][-10000:]])
            tests = _run(["npm", "test", "--if-present"], root, 2400)
            checks["unit_tests"] = _check(("passed" if tests["returncode"] == 0 else "failed") if "test" in scripts else "not_configured",
                "npm test script completed." if "test" in scripts and tests["returncode"] == 0 else ("npm test failed." if "test" in scripts else "No test script is configured."),
                [tests["output"][-10000:]])
        else:
            raise RuntimeError(f"Unsupported package ecosystem: {ecosystem}")

        sbom_path = Path(temporary) / "candidate-sbom.cdx.json"
        sbom, sbom_meta = _fresh_sbom(root, sbom_path, extra_components=resolved_components)
        osv_report, security_check = _osv_reassess(sbom.get("components") or [])
        checks["security_reassessment"] = security_check
        evidence["fresh_sbom"] = sbom_meta
        evidence["osv_reassessment"] = osv_report
        evidence["tool_versions"] = {
            name: _run(command, root, 30)["output"].strip()[:500]
            for name, command in (("git", ["git", "--version"]), ("syft", ["syft", "version"]),
                                  ("maven", ["mvn", "-version"]) if ecosystem.startswith("maven")
                                  else ("npm", ["npm", "--version"]))
        }
    return {"candidate_version": candidate, "source_commit": source_commit,
            "checks": checks, "evidence": evidence}


def main() -> int:
    job = json.loads(os.environ["EOSA_JOB_DOCUMENT"])
    api_url = os.environ["EOSA_API_URL"]
    token = os.environ["EOSA_JOB_TOKEN"]
    try:
        result = execute(job)
    except Exception as exc:
        result = {"candidate_version": job.get("candidate_version"),
                  "source_commit": job.get("source_commit"),
                  "checks": {
                      "dependency_resolution": _check("inconclusive", str(exc)),
                      "dependency_conflicts": _check("inconclusive", "Execution stopped before dependency conflict analysis."),
                      "build": _check("not_run", "Execution stopped before build."),
                      "unit_tests": _check("not_run", "Execution stopped before tests."),
                      "security_reassessment": _check("not_run", "Execution stopped before fresh SBOM/OSV reassessment."),
                  }, "evidence": {"execution_error": str(exc)[:2000]}}
    try:
        _api_submit(api_url, job["job_id"], token, result)
        return 0
    except Exception as exc:
        print(f"Failed to submit compatibility evidence: {exc}", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
