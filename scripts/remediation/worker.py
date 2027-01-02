"""Disposable EOSA compatibility worker.

Runs in an isolated Docker container on a GitHub Actions hosted runner. It checks
out a pinned source revision, enforces remediation gates, applies and verifies a
candidate update, builds/tests the project, and submits engineering evidence.
Security assessment is performed separately from compatibility validation.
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


def _run(command: list[str], cwd: Path, timeout: int = 1800,
         output_limit: int | None = 30000) -> dict:
    """Run a subprocess and optionally bound the returned log text.

    Most commands retain the historical 30k tail limit. Maven reactor parsing
    opts out because its per-project dependency:tree markers may occur well
    before the end-of-build reactor summary.
    """
    try:
        result = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout, check=False,
                                env={**os.environ, "CI": "true", "MAVEN_OPTS": "-Xmx2g"})
        output = result.stdout or ""
        if output_limit is not None:
            output = output[-output_limit:]
        return {"returncode": result.returncode, "output": output}
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        output = str(output)
        if output_limit is not None:
            output = output[-output_limit:]
        return {"returncode": 124, "output": output + "\nCommand timed out"}


class GateExecutionError(RuntimeError):
    """A remediation gate stopped execution before downstream work was safe."""
    def __init__(self, gate: str, status: str, message: str):
        super().__init__(message)
        self.gate = gate
        self.status = status


def _check(status: str, summary: str, evidence: list[str] | None = None) -> dict:
    # The API compatibility contract limits each evidence string to 2,000 chars.
    # Truncate each entry here so verbose Maven/SBOM logs cannot invalidate the
    # entire result payload with HTTP 422.
    bounded_evidence = [str(item)[:2000] for item in (evidence or [])[:50]]
    return {"status": status, "summary": summary[:2000], "evidence": bounded_evidence}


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
    try:
        with urlopen(request, timeout=60) as response:
            response.read()
    except HTTPError as exc:
        # urllib raises HTTPError for non-2xx responses; retain the API's
        # structured validation detail in the Kubernetes worker log.
        body = exc.read(8000).decode("utf-8", "replace").strip()
        detail = body[:4000] if body else "No response body"
        raise RuntimeError(f"Compatibility result submission failed: HTTP {exc.code} {exc.reason}: {detail}") from exc


def _safe_repo(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value):
        raise ValueError("source_repository must be a plain owner/repository slug; URL or credential-bearing values are not accepted")
    allowed = {
        item.strip().rstrip("/").removesuffix(".git")
        for item in os.environ.get("EOSA_ALLOWED_SOURCE_REPOSITORIES", "").split(",")
        if item.strip()
    }
    requested = value.rstrip("/").removesuffix(".git")
    if not allowed or requested not in allowed:
        configured = ", ".join(sorted(allowed)) if allowed else "(empty)"
        raise ValueError(
            "Source repository '" + requested + "' is not in EOSA_ALLOWED_SOURCE_REPOSITORIES; "
            "configured repository slugs: " + configured
        )
    return requested


def _validated_version(version: str) -> str:
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,199}", version):
        raise ValueError("Candidate version contains unsupported characters")
    return version


def _xml_local(element) -> str:
    return element.tag.rsplit('}', 1)[-1] if isinstance(element.tag, str) else ''

def _maven_parent_chain(root: Path, module_pom: Path) -> list[Path]:
    """Return module-to-parent POM chain using Maven relativePath semantics."""
    chain, current, seen = [], module_pom.resolve(), set()
    while current not in seen:
        seen.add(current)
        if root.resolve() not in current.parents and current != root.resolve():
            raise RuntimeError('Maven parent POM resolves outside the pinned repository')
        if not current.is_file():
            raise RuntimeError('Maven parent POM is unavailable: ' + str(current.relative_to(root)))
        chain.append(current)
        project = ET.parse(current).getroot()
        parent = next((item for item in project if _xml_local(item) == 'parent'), None)
        if parent is None:
            break
        relative = next((item for item in parent if _xml_local(item) == 'relativePath'), None)
        relative_value = (relative.text or '').strip() if relative is not None else '../pom.xml'
        if relative is not None and not relative_value:
            # Maven's empty relativePath explicitly disables local parent lookup.
            # Keep the selected module POM in the chain and stop here: declarations
            # and properties owned by this module remain editable. If the dependency
            # or version is inherited from the external parent/BOM, downstream lookup
            # will fail closed because no local owner exists in this chain.
            break
        candidate = (current.parent / relative_value).resolve()
        if candidate.is_dir(): candidate = candidate / 'pom.xml'
        if not candidate.is_file():
            raise RuntimeError('Maven parent POM cannot be resolved locally for ' + str(current.relative_to(root)))
        current = candidate
    return chain

def _maven_dependency_declarations(pom: Path, group: str, artifact: str) -> list[dict]:
    project = ET.parse(pom).getroot()
    found = []
    for section in project.iter():
        if _xml_local(section) not in {'dependencies'}: continue
        for dependency in list(section):
            if _xml_local(dependency) != 'dependency': continue
            fields = {_xml_local(item): (item.text or '').strip() for item in dependency}
            if fields.get('groupId') == group and fields.get('artifactId') == artifact:
                found.append({'version': fields.get('version', ''), 'scope': fields.get('scope', ''),
                              'type': fields.get('type', 'jar'), 'classifier': fields.get('classifier', '')})
    return found

def _maven_property_owner(chain: list[Path], property_name: str) -> tuple[Path, str]:
    for pom in chain:
        project = ET.parse(pom).getroot()
        properties = next((item for item in project if _xml_local(item) == 'properties'), None)
        if properties is None: continue
        for item in list(properties):
            if _xml_local(item) == property_name:
                return pom, (item.text or '').strip()
    raise RuntimeError('Maven property ' + property_name + ' has no editable definition in the selected module parent chain')

def _replace_maven_property(pom: Path, property_name: str, current: str, candidate: str, root: Path) -> None:
    source = pom.read_text()
    tag = r'(?:[A-Za-z_][A-Za-z0-9_.-]*:)?' + re.escape(property_name)
    pattern = re.compile(r'(<'+tag+r'\b[^>]*>)\s*'+re.escape(current)+r'\s*(</'+tag+r'\s*>)')
    updated, count = pattern.subn(lambda match: match.group(1) + candidate + match.group(2), source, count=1)
    if count != 1:
        raise RuntimeError('Could not locate exactly one editable property ' + property_name + ' in ' + str(pom.relative_to(root)))
    pom.write_text(updated)

def _add_maven_dependency_management_override(pom: Path, group: str, artifact: str,
                                               version: str) -> None:
    """Add a module-scoped dependencyManagement override for a graph-proven transitive dependency."""
    source = pom.read_text()
    project = ET.fromstring(source)  # Reject malformed POMs before editing.
    dependency = (
        "<dependency><groupId>" + group + "</groupId>"
        "<artifactId>" + artifact + "</artifactId>"
        "<version>" + version + "</version></dependency>"
    )
    # Keep the override in the selected module POM. This intentionally avoids
    # changing a reactor-wide parent or an unrelated imported BOM.
    dm_pattern = re.compile(r"<(?P<prefix>(?:[A-Za-z_][\w.-]*:)?)dependencyManagement\b[^>]*>(?P<body>.*?)</(?P=prefix)dependencyManagement\s*>", re.S)
    dm_match = dm_pattern.search(source)
    if dm_match:
        body = dm_match.group("body")
        deps_pattern = re.compile(r"<(?P<prefix>(?:[A-Za-z_][\w.-]*:)?)dependencies\b[^>]*>(?P<body>.*?)</(?P=prefix)dependencies\s*>", re.S)
        deps_match = deps_pattern.search(body)
        if deps_match:
            new_body = body[:deps_match.end("body")] + dependency + body[deps_match.end("body"):]
            replacement = dm_match.group(0)[:dm_match.start("body") - dm_match.start()] + new_body + dm_match.group(0)[dm_match.end("body") - dm_match.start():]
        else:
            prefix = dm_match.group("prefix") or ""
            replacement = dm_match.group(0)[:dm_match.end("body") - dm_match.start()] + "<" + prefix + "dependencies>" + dependency + "</" + prefix + "dependencies>" + dm_match.group(0)[dm_match.end("body") - dm_match.start():]
        updated = source[:dm_match.start()] + replacement + source[dm_match.end():]
    else:
        project_close = re.search(r"</(?P<prefix>(?:[A-Za-z_][\w.-]*:)?)project\s*>", source)
        if not project_close:
            raise RuntimeError("Could not locate the closing project element in selected module POM")
        prefix = project_close.group("prefix") or ""
        block = "<" + prefix + "dependencyManagement><" + prefix + "dependencies>" + dependency + "</" + prefix + "dependencies></" + prefix + "dependencyManagement>"
        updated = source[:project_close.start()] + block + source[project_close.start():]
    ET.fromstring(updated)  # Validate the resulting XML before writing.
    pom.write_text(updated)


def _unresolved_selected_owner_properties(owner_traces: list[dict]) -> list[dict]:
    """Return unresolved property expressions only for declarations controlling this consumer.

    Non-controlling declarations are retained in collateral evidence but must not
    block ownership proof for a different selected module occurrence.
    """
    return [
        {"coordinate": trace.get("coordinate"), "declaration": declaration}
        for trace in owner_traces
        for declaration in (trace.get("upstream_pom_provenance") or {}).get("declarations", [])
        if declaration.get("controls_selected_consumer") is not False
        and declaration.get("property_reference")
        and not declaration.get("resolved_version_expression")
    ]


def _maven_path_node_coordinate(node: dict) -> tuple[str, str, str] | None:
    """Return groupId, artifactId and version from a graph node.

    Canonical graph nodes often carry Maven coordinates but no PURL. Accept
    both G:A:type:version[:scope] and G:A:version forms; PURL is a fallback,
    not a prerequisite for provenance inspection.
    """
    coordinate = str(node.get("coordinate") or node.get("package_name") or "").strip()
    if coordinate:
        parts = coordinate.split(":")
        if len(parts) >= 4 and all(parts[:2]) and parts[2] and parts[3]:
            # Maven graph coordinates: group:artifact:packaging:version[:scope]
            return parts[0], parts[1], parts[3]
        if len(parts) == 3 and all(parts):
            return parts[0], parts[1], parts[2]
    node_purl = str(node.get("purl") or "")
    match = re.match(r"^pkg:maven/([^/]+)/([^@?#]+)@([^?#]+)", node_purl)
    if match:
        return match.group(1), match.group(2), match.group(3)
    return None


def _update_maven(root: Path, package: dict, version: str, dependency_context: dict) -> tuple[dict, dict]:
    """Resolve Maven declaration/property ownership from canonical selected module paths."""
    from scripts.vulnerability_applicability import maven_compare, _purl_identity
    group, artifact = package.get('namespace'), package.get('name')
    version = _validated_version(version)
    selected_modules = _selected_maven_modules(root, dependency_context)
    canonical_purl = str(package.get('purl') or '')
    if canonical_purl != str(dependency_context.get('purl') or ''):
        raise RuntimeError('Worker package PURL does not match canonical inventory dependency context')
    if not group or not artifact:
        raise ValueError('Maven package is missing groupId or artifactId')
    targets = {}
    for module in selected_modules:
        chain = _maven_parent_chain(root, Path(module['pom']))
        declarations = []
        for pom in chain:
            declarations.extend((pom, item) for item in _maven_dependency_declarations(pom, str(group), str(artifact)))
        if not declarations:
            # Trace local reactor POMs represented by intermediate nodes in the
            # immutable selected dependency path. These are diagnostic only:
            # dependencyManagement in a dependency module does not manage the
            # consumer module's transitive graph.
            from scripts.remediation.maven_provenance import inspect_dependency_provenance
            path_traces = []
            local_repository_result = _run(["mvn", "-B", "-ntp", "help:evaluate", "-Dexpression=settings.localRepository", "-q", "-DforceStdout"], root, 180)
            if local_repository_result["returncode"] != 0: raise RuntimeError("Maven local repository could not be determined: " + local_repository_result["output"][-1500:])
            repository_values = [line.strip() for line in local_repository_result["output"].splitlines() if line.strip() and not line.startswith("[")]
            if not repository_values: raise RuntimeError("Maven did not report settings.localRepository")
            repository_path = Path(repository_values[-1]).expanduser()
            local_repository = (root / repository_path).resolve() if not repository_path.is_absolute() else repository_path.resolve()
            # Use immutable assessment paths as the source of truth. Fetch only external
            # POM artifacts named by those paths; never resolve the whole selected module
            # as a standalone project (NiFi reactor SNAPSHOT dependencies would fail).
            path_rows = [row for row in (dependency_context.get("selected_paths") or [])
                         if str(row.get("module_path") or "") == module["module_path"]]
            for path_row in path_rows:
                for node in (path_row.get("nodes") or []):
                    parsed_coordinate = _maven_path_node_coordinate(node)
                    if not parsed_coordinate:
                        continue
                    node_group, node_artifact, node_version = parsed_coordinate
                    # The selected consumer root and the target package are not
                    # intermediate provenance owners. Inspect only nodes between them.
                    if node_artifact == str(artifact) and node_group == str(group):
                        continue
                    module_coordinate = str(module.get("coordinate") or "")
                    module_parts = module_coordinate.split(":")
                    if len(module_parts) >= 2 and node_group == module_parts[0] and node_artifact == module_parts[1]:
                        continue
                    local_matches = []
                    for candidate_pom in root.rglob("pom.xml"):
                        if "target" in candidate_pom.parts:
                            continue
                        try:
                            candidate_root = ET.parse(candidate_pom).getroot()
                        except ET.ParseError:
                            continue
                        artifact_id = next(((item.text or "").strip() for item in candidate_root
                                            if _xml_local(item) == "artifactId"), "")
                        group_id = next(((item.text or "").strip() for item in candidate_root
                                         if _xml_local(item) == "groupId"), "")
                        if artifact_id == node_artifact and (not group_id or group_id == node_group):
                            local_matches.append(str(candidate_pom.relative_to(root)))
                    local_declarations = []
                    for relative_pom in local_matches:
                        local_pom = root / relative_pom
                        for declaration in _maven_dependency_declarations(local_pom, str(group), str(artifact)):
                            expression = declaration.get("version") or ""
                            property_match = re.fullmatch(r"\$\{([A-Za-z0-9_.-]+)\}", expression)
                            local_declarations.append({
                                "pom": relative_pom,
                                "version_expression": expression,
                                "property_reference": property_match.group(1) if property_match else None,
                                "scope": declaration.get("scope"),
                                "type": declaration.get("type"),
                                "classifier": declaration.get("classifier"),
                                "controls_selected_consumer": False
                            })
                    if local_matches:
                        upstream_provenance = {
                            "declarations": local_declarations, "unresolved": [],
                            "complete": True, "source": "local_reactor_pom"
                        }
                    else:
                        pom_fetch = _run([
                            "mvn", "-B", "-ntp",
                            "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get",
                            f"-Dartifact={node_group}:{node_artifact}:{node_version}:pom",
                            "-Dtransitive=false"
                        ], root, 600)
                        if pom_fetch["returncode"] != 0:
                            upstream_provenance = {
                                "declarations": [], "complete": False,
                                "unresolved": [{
                                    "coordinate": f"{node_group}:{node_artifact}:{node_version}",
                                    "reason": "upstream_pom_fetch_failed",
                                    "detail": pom_fetch["output"][-1500:]
                                }]
                            }
                        else:
                            def fetch_upstream_pom(fetch_group, fetch_artifact, fetch_version):
                                return _run([
                                    "mvn", "-B", "-ntp",
                                    "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get",
                                    f"-Dartifact={fetch_group}:{fetch_artifact}:{fetch_version}:pom",
                                    "-Dtransitive=false"
                                ], root, 600)
                            upstream_provenance = inspect_dependency_provenance(
                                local_repository, node_group, node_artifact, node_version,
                                str(group), str(artifact), fetch_pom=fetch_upstream_pom
                            )
                    path_traces.append({
                        "coordinate": f"{node_group}:{node_artifact}:{node_version}",
                        "role": "intermediate_dependency_path_node",
                        "local_reactor_poms": sorted(local_matches),
                        "matching_package_declarations": local_declarations,
                        "upstream_pom_provenance": upstream_provenance,
                        "is_package_owner": False,
                        "note": "Upstream artifact POM declarations establish provenance, not consumer-side dependency management."
                    })
            # No editable owner exists in the selected module/parent chain. A
            # module-scoped override is safe only when the captured occurrence
            # inventory proves this package is selected everywhere in this module
            # and the selected POM is not a parent of another reactor module.
            all_upstream_declarations = [declaration for trace in path_traces
                                         for declaration in (trace.get("upstream_pom_provenance") or {}).get("declarations", [])]
            # Preserve every declaration in path_traces for collateral reporting, but
            # only declarations not explicitly marked non-controlling can establish
            # provenance for the selected consumer. A declaration in a sibling module
            # must never become the selected occurrence's owner merely because it was
            # encountered on the dependency path.
            upstream_declarations = [
                declaration for declaration in all_upstream_declarations
                if declaration.get("controls_selected_consumer") is not False
            ]
            if not upstream_declarations:
                raise RuntimeError("Maven ownership is inconclusive: no upstream artifact POM or imported BOM declaration for the target dependency was found on the selected dependency path.")
            # Evaluate completeness only for POMs that actually declare the target.
            # Unrelated intermediate POMs may import unrelated BOMs that are irrelevant
            # to this dependency's version provenance.
            owner_traces = [
                trace for trace in path_traces
                if (trace.get("upstream_pom_provenance") or {}).get("declarations")
            ]
            incomplete_provenance = [
                {"coordinate": trace.get("coordinate"),
                 "unresolved": (trace.get("upstream_pom_provenance") or {}).get("unresolved") or []}
                for trace in owner_traces
                if not (trace.get("upstream_pom_provenance") or {}).get("complete", False)
                or (trace.get("upstream_pom_provenance") or {}).get("unresolved")
            ]
            unresolved_properties = _unresolved_selected_owner_properties(owner_traces)
            if unresolved_properties:
                incomplete_provenance.extend(unresolved_properties)
            if incomplete_provenance:
                raise RuntimeError("Maven ownership is inconclusive: upstream version provenance is incomplete; "
                                   + json.dumps(incomplete_provenance, sort_keys=True)[:3000])
            upstream_owner = None
            upstream_boms = []
            collateral_declarations = []
            for trace in path_traces:
                provenance = trace.get("upstream_pom_provenance") or {}
                upstream_boms.extend(provenance.get("imported_boms") or [])
                for declaration in provenance.get("declarations") or []:
                    if declaration.get("controls_selected_consumer") is False:
                        collateral_declarations.append({
                            "coordinate": trace.get("coordinate"),
                            "pom": declaration.get("pom"),
                            "version_expression": declaration.get("version_expression"),
                            "property_reference": declaration.get("property_reference"),
                            "controls_selected_consumer": False,
                        })
                    elif upstream_owner is None:
                        upstream_owner = {
                            "coordinate": declaration.get("owner_coordinate") or trace.get("coordinate"),
                            "pom_name": Path(str(declaration.get("pom") or "")).name or None,
                            "dependency": str(group) + ":" + str(artifact),
                            "version_expression": declaration.get("version_expression"),
                            "property_reference": declaration.get("property_reference"),
                            "resolved_version": declaration.get("resolved_version_expression"),
                            "owner_role": declaration.get("owner_role"),
                            "section": declaration.get("section"),
                            "editable_in_selected_source": False,
                        }
            if not upstream_owner:
                raise RuntimeError("Maven ownership is inconclusive: upstream declaration provenance could not be summarized for the selected transitive dependency.")
            enumeration = dependency_context.get("path_enumeration") or {}
            if not enumeration.get("complete") or enumeration.get("truncated"):
                raise RuntimeError("Maven ownership is inconclusive: occurrence enumeration is incomplete; scoped override is unsafe.")
            occurrences = [item for item in (dependency_context.get("associated_occurrences") or [])
                           if str(item.get("module_path") or item.get("module_selector") or "") == module["module_path"]]
            package_occurrences = []
            for occurrence in occurrences:
                versions = _assessment_occurrence_versions([occurrence], module["module_path"],
                    canonical_purl, str(group), str(artifact))
                if versions:
                    package_occurrences.append((occurrence, versions))
            if not package_occurrences or any(
                str(item.get("resolution_status") or "").lower() != "selected"
                or versions != {str(package.get("version") or "")}
                for item, versions in package_occurrences
            ):
                raise RuntimeError("Maven ownership is inconclusive: not every package occurrence in the selected module is selected at the captured installed version.")
            selected_pom = Path(module["pom"]).resolve()
            inheritors = []
            for candidate_pom in root.rglob("pom.xml"):
                if candidate_pom.resolve() == selected_pom or "target" in candidate_pom.parts:
                    continue
                try:
                    if selected_pom in _maven_parent_chain(root, candidate_pom):
                        inheritors.append(str(candidate_pom.relative_to(root)))
                except (RuntimeError, ET.ParseError):
                    continue
            if inheritors:
                raise RuntimeError("Maven ownership is inconclusive: selected module POM is inherited by other reactor modules: " + ", ".join(sorted(inheritors)[:20]))
            current = str(package.get("version") or "")
            if not current:
                raise RuntimeError("Maven ownership is inconclusive: installed version is absent from immutable package context.")
            target_key = (str(selected_pom), "__scoped_override__:" + str(group) + ":" + str(artifact))
            targets[target_key] = {
                "pom": selected_pom, "property": None, "current": current,
                "modules": {module["module_path"]}, "scoped_override": True,
                "path_trace": path_traces, "parent_chain": [str(item.relative_to(root)) for item in chain],
                "occurrence_count": len(package_occurrences),
                "upstream_owner": upstream_owner,
                "imported_boms": upstream_boms,
                "collateral_declarations": collateral_declarations,
            }
            continue
        # Prefer the nearest declaration in the module's inheritance chain.
        declaration_pom, declaration = declarations[0]
        raw_version = declaration.get('version') or ''
        if not raw_version:
            # Version is supplied by dependencyManagement; find the nearest managed declaration.
            managed = []
            for pom in chain:
                project = ET.parse(pom).getroot()
                for section in project.iter():
                    if _xml_local(section) != 'dependencyManagement': continue
                    for deps in section.iter():
                        if _xml_local(deps) != 'dependencies': continue
                        for dep in list(deps):
                            if _xml_local(dep) != 'dependency': continue
                            fields = {_xml_local(item): (item.text or '').strip() for item in dep}
                            if fields.get('groupId') == group and fields.get('artifactId') == artifact and fields.get('version'):
                                managed.append((pom, fields['version']))
                if managed: break
            if not managed: raise RuntimeError('No explicit or managed version declaration found for selected module ' + module['module_path'])
            declaration_pom, raw_version = managed[0]
        reference = re.fullmatch(r'\$\{([A-Za-z0-9_.-]+)\}', raw_version)
        if reference:
            property_name = reference.group(1)
            owner, effective_declared = _maven_property_owner(chain, property_name)
            if not effective_declared: raise RuntimeError('Maven property ' + property_name + ' is empty in its owning POM')
            current = effective_declared
            target_key = (str(owner), property_name)
            targets[target_key] = {'pom': owner, 'property': property_name, 'current': current, 'modules': set()}
        else:
            current = raw_version
            target_key = (str(declaration_pom), '__literal__:' + str(group) + ':' + str(artifact))
            targets[target_key] = {'pom': declaration_pom, 'property': None, 'current': current, 'modules': set(), 'declaration_pom': declaration_pom}
        targets[target_key]['modules'].add(module['module_path'])
    if not targets: raise RuntimeError('No editable Maven declaration was resolved from canonical selected paths')
    updates = []
    for target in targets.values():
        current = target['current']
        comparison = maven_compare(version, current)
        if comparison is None: raise RuntimeError('Cannot compare candidate ' + version + ' with effective declared Maven version ' + current)
        if comparison <= 0: raise RuntimeError('Candidate ' + version + ' is not newer than effective declared Maven version ' + current + '; refusing downgrade or no-op')
    # A property can be shared with modules outside the selected paths. Record all consumers;
    # do not silently widen the change beyond the canonical selected scope.
    for target in targets.values():
        owner = target['pom']
        if target.get("scoped_override"):
            owner = target["pom"]
            consumers = []
            updates.append({
                "pom": str(owner.relative_to(root)), "property": None,
                "previous_version": target["current"], "candidate_version": version,
                "selected_modules": sorted(target["modules"]),
                "property_definitions": [],
                "change_type": "module_scoped_dependency_management_override",
                "maven_declaration_trace": {
                    "dependency_declarations": [],
                    "parent_inheritance_chain": target["parent_chain"],
                    "properties": [],
                    "imported_boms": [],
                    "dependency_path_trace": target["path_trace"],
                    "actual_version_owner": {
                        "kind": "upstream_transitive_dependency",
                        "upstream_declaration": target["upstream_owner"],
                        "editable_in_selected_source": False,
                        "consumer_edit_location": str(owner.relative_to(root)),
                        "consumer_edit_strategy": "module_scoped_dependency_management_override",
                        "installed_version": target["current"]
                    },
                    "imported_boms": target["imported_boms"],
                    "collateral_path_declarations": target["collateral_declarations"],
                    "affected_consumers": [],
                    "external_consumers": [],
                    "consumer_scope": {
                        "selected_module": sorted(target["modules"]),
                        "selected_pom_has_reactor_inheritors": False,
                        "reactor_inheritors": [],
                        "override_scope": "selected_module_only",
                    },
                    "consumer_assessment": "selected_module_only_no_reactor_inheritors",
                    "occurrence_preflight": {
                        "selected_occurrences": target["occurrence_count"],
                        "all_selected_at_installed_version": True,
                        "enumeration_complete": True
                    }
                },
                "_owner_path": owner
            })
            continue
        if target['property'] is None:
            raise RuntimeError('Selected Maven dependency uses a literal version in ' + str(target.get('declaration_pom', owner).relative_to(root)) + '; literal declaration ownership is identified but safe literal editing is not yet implemented. Gate 2 remains inconclusive.')
        property_name = target['property']
        consumers = []
        selected_poms = {str(Path(item["pom"]).resolve()) for item in selected_modules}
        owner_resolved = owner.resolve()
        for pom in root.rglob("pom.xml"):
            if "target" in pom.parts:
                continue
            try:
                chain = _maven_parent_chain(root, pom)
            except (RuntimeError, ET.ParseError):
                continue
            if owner_resolved in chain and pom.resolve() != owner_resolved:
                consumers.append(str(pom.relative_to(root)))
        external_consumers = sorted(
            path for path in consumers
            if str((root / path).resolve()) not in selected_poms
        )
        if external_consumers:
            raise RuntimeError(
                "Maven property " + property_name + " is inherited by modules outside the selected remediation scope: "
                + ", ".join(external_consumers[:20])
                + ". Refusing a shared-owner edit until collateral occurrences are explicitly validated."
            )
        updates.append({
            'pom': str(owner.relative_to(root)), 'property': property_name,
            'previous_version': target['current'], 'candidate_version': version,
            'selected_modules': sorted(target['modules']),
            'property_definitions': consumers,
            'maven_declaration_trace': {
                'dependency_declarations': [
                    {'pom': str(path.relative_to(root)), 'version_expression': item.get('version'),
                     'scope': item.get('scope'), 'type': item.get('type'),
                     'classifier': item.get('classifier')}
                    for path, item in declarations
                ],
                'parent_inheritance_chain': [str(path.relative_to(root)) for path in chain],
                'properties': [{'name': property_name, 'owner_pom': str(owner.relative_to(root)),
                                'effective_value': target['current']}],
                'imported_boms': [
                    {'pom': str(path.relative_to(root)), 'group_id': fields.get('groupId'),
                     'artifact_id': fields.get('artifactId'), 'version_expression': fields.get('version')}
                    for path in chain for dependency in ET.parse(path).getroot().iter()
                    if _xml_local(dependency) == 'dependency'
                    for fields in [{_xml_local(item): (item.text or '').strip() for item in dependency}]
                    if fields.get('type') == 'pom' and fields.get('scope') == 'import'
                ],
                'actual_version_owner': {'pom': str(owner.relative_to(root)),
                                         'property': property_name, 'version': target['current']},
                'affected_consumers': consumers,
                'external_consumers': external_consumers,
                'consumer_assessment': 'complete_no_external_consumers' if not external_consumers else 'blocked_external_consumers',
            },
            '_owner_path': owner, '_property_name': property_name
        })
    # All owners and collateral consumers are proven before the first file is modified.
    _log("Step 3/7: applying the approved candidate source edit after ownership preflight.")
    for update in updates:
        if update.get('change_type') == 'module_scoped_dependency_management_override':
            _add_maven_dependency_management_override(
                root / update['pom'], str(group), str(artifact), version
            )
            update.pop("_owner_path", None)
            continue
        _replace_maven_property(update['_owner_path'], update['_property_name'],
                                 update['previous_version'], version, root)
        update.pop('_owner_path', None)
        update.pop('_property_name', None)
    changed = _run(['git', 'status', '--porcelain'], root, 30)
    if not changed['output'].strip(): raise RuntimeError('Maven declaration update produced no source changes')
    evidence = {'maven_declarations': updates,
        'canonical_dependency_context': {'package_id': dependency_context.get('package_id'),
            'purl': canonical_purl, 'selected_modules': [item['module_path'] for item in selected_modules]}}
    if len(updates) == 1:
        # Preserve the established single-declaration evidence contract for existing consumers.
        evidence['maven_declaration'] = {key: updates[0][key] for key in ('pom', 'property', 'previous_version', 'candidate_version', 'change_type', 'maven_declaration_trace') if key in updates[0]}
    return {'returncode': 0, 'output': json.dumps(updates)}, evidence


def _associated_maven_modules(root: Path, dependency_context: dict) -> list[dict]:
    """Resolve every canonical module association, including omitted occurrences."""
    enumeration = dependency_context.get("path_enumeration")
    if enumeration and (not enumeration.get("complete", False) or enumeration.get("truncated")):
        raise RuntimeError("Canonical dependency occurrence enumeration is incomplete; refusing partial Maven validation")
    occurrences = dependency_context.get("associated_occurrences") or []
    paths = dependency_context.get("selected_paths") or []
    module_paths = {str(item.get("module_path") or "").strip() for item in occurrences}
    if not occurrences:
        module_paths.update(str(item.get("module_path") or "").strip() for item in paths)
    module_paths.discard("")
    if not module_paths:
        raise RuntimeError("Canonical dependency context has no associated Maven modules")
    modules = []
    for module_path in sorted(module_paths):
        relative = Path(module_path)
        if relative.is_absolute() or ".." in relative.parts:
            raise RuntimeError("Canonical module path is missing or unsafe")
        pom = (root / relative / "pom.xml").resolve()
        if root.resolve() not in pom.parents or not pom.is_file():
            raise RuntimeError("Associated module POM is unavailable: " + module_path)
        module_coordinate = None
        for path_row in paths:
            if str(path_row.get("module_path") or "") != module_path:
                continue
            for node in (path_row.get("nodes") or []):
                parsed = _maven_path_node_coordinate(node)
                if parsed:
                    module_coordinate = ":".join(parsed)
                    break
            if module_coordinate:
                break
        if not module_coordinate:
            raise RuntimeError(
                "Canonical Maven dependency path does not contain a project coordinate for associated module "
                + module_path + "; reactor-aware dependency verification cannot safely select its project output."
            )
        modules.append({"module_path": module_path, "pom": str(pom), "coordinate": module_coordinate})
    return modules


def _selected_maven_modules(root: Path, dependency_context: dict) -> list[dict]:
    """Validate canonical selected paths and resolve their reactor module POMs."""
    if not isinstance(dependency_context, dict):
        raise RuntimeError("Canonical dependency context is missing")
    package_id = dependency_context.get("package_id")
    package_purl = dependency_context.get("purl")
    paths = dependency_context.get("selected_paths") or []
    if not package_id or not package_purl or not paths:
        raise RuntimeError("Canonical dependency context lacks package identity or selected paths")
    enumeration = dependency_context.get("path_enumeration")
    if enumeration and (not enumeration.get("complete", False) or enumeration.get("truncated")):
        raise RuntimeError("Canonical dependency occurrence enumeration is incomplete; refusing partial Maven remediation")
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
        module_coordinate = None
        for node in nodes:
            parsed = _maven_path_node_coordinate(node)
            if parsed:
                module_coordinate = ":".join(parsed)
                break
        if not module_coordinate:
            raise RuntimeError("Selected module coordinate is absent from the immutable dependency path: " + module_path)
        modules[module_path] = {"module_path": module_path, "module_id": path.get("module_id"),
                                "module_name": path.get("module_name"), "pom": str(pom),
                                "coordinate": module_coordinate}
    return list(modules.values())


def _maven_project_tree_section(output: str, coordinate: str) -> tuple[str, str]:
    """Select one project's dependency-tree output from Maven reactor logs.

    Maven versions/plugin configurations emit either a reactor project banner
    (---< group:artifact >---) or a dependency-plugin execution marker
    (...:tree (...) @ artifactId ---). Support both formats.
    """
    parts = coordinate.split(":")
    if len(parts) < 2:
        raise RuntimeError("Selected Maven module coordinate is invalid: " + coordinate)
    wanted_group, wanted_artifact = parts[0], parts[1]
    lines = output.splitlines()

    # Preferred form in Maven 3 / maven-dependency-plugin reactor output.
    # Every @ artifactId marker starts a new dependency-tree invocation; use
    # the following project coordinate line to verify the group as well.
    execution_pattern = re.compile(
        r"maven-dependency-plugin:[^:\s]+:tree\s+\([^)]*\)\s+@\s+([^\s]+)"
    )
    executions = []
    for index, line in enumerate(lines):
        match = execution_pattern.search(line)
        if match:
            executions.append((index, match.group(1).strip()))

    for position, (start, artifact_id) in enumerate(executions):
        end = executions[position + 1][0] if position + 1 < len(executions) else len(lines)
        section = "\n".join(lines[start:end])
        # Dependency tree root is printed immediately after the plugin marker.
        root_match = re.search(
            r"(?m)^\[INFO\]\s+([^\s:]+):([^\s:]+):(?:[^:]+):([^\s]+)",
            section,
        )
        if artifact_id != wanted_artifact:
            continue
        if root_match and root_match.group(1) == wanted_group and root_match.group(2) == wanted_artifact:
            return section, wanted_group + ":" + wanted_artifact
        # Some plugin output omits the root line in quiet/custom logging. The
        # artifactId marker remains authoritative within the -pl selected build.
        if not root_match:
            return section, wanted_group + ":" + wanted_artifact

    # Newer Maven output may delimit every reactor project with a banner.
    banner_pattern = re.compile(r"-{3,}<\s*([^>]+?)\s*>-{3,}")
    banners = []
    for index, line in enumerate(lines):
        plain = line.split("[INFO]", 1)[-1].strip()
        match = banner_pattern.search(plain)
        if match:
            banners.append((index, match.group(1).strip()))
    for position, (start, project_coordinate) in enumerate(banners):
        end = banners[position + 1][0] if position + 1 < len(banners) else len(lines)
        project_parts = project_coordinate.split(":")
        if len(project_parts) >= 2 and project_parts[0] == wanted_group and project_parts[1] == wanted_artifact:
            return "\n".join(lines[start:end]), project_coordinate

    raise RuntimeError(
        "Maven reactor dependency:tree output did not contain the selected project "
        + wanted_group + ":" + wanted_artifact
        + "; dependency-plugin project markers=" + repr([value for _, value in executions])
        + "; reactor project headers=" + repr([value for _, value in banners])
    )


class MavenTreeResolutionError(RuntimeError):
    """A reactor-aware candidate dependency tree could not be produced safely."""

    def __init__(self, message: str, module_logs: list[dict]):
        super().__init__(message)
        self.module_logs = module_logs


def _maven_reactor_command(root: Path, module: dict, goals: list[str],
                          also_make: bool = True) -> list[str]:
    """Build a selected Maven module, optionally including required reactor prerequisites."""
    module_path = str(module.get("module_path") or "").strip()
    relative = Path(module_path)
    if not module_path or relative.is_absolute() or ".." in relative.parts:
        raise RuntimeError("Selected Maven module path is missing or unsafe")
    root_pom = root / "pom.xml"
    if not root_pom.is_file():
        raise RuntimeError("Pinned Maven reactor root pom.xml is missing; refusing standalone module execution")
    command = ["mvn", "-B", "-ntp", "-f", str(root_pom), "-pl", module_path]
    if also_make:
        command.append("-am")
    return [*command, *goals]


def _maven_module_snapshot(root: Path, modules: list[dict]) -> tuple[dict, dict]:
    snapshots, logs = {}, []
    root_pom = root / "pom.xml"
    if not root_pom.is_file():
        raise MavenTreeResolutionError(
            "Maven reactor root pom.xml is missing; refusing standalone dependency-tree resolution", []
        )
    for module in modules:
        command = [
            "mvn", "-B", "-ntp", "-f", str(root_pom),
            "-pl", module["module_path"], "-am",
            "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree",
            "-Dverbose",
        ]
        # Parse the full reactor log: dependency:tree execution markers can
        # precede the reactor summary by substantially more than 30k characters.
        # Keep the full text in memory only for this targeted Maven command;
        # structured failure evidence below remains bounded.
        result = _run(command, root, 1800, output_limit=None)
        selected_tree = ""
        selected_header = ""
        section_error = None
        if result["returncode"] == 0:
            try:
                selected_tree, selected_header = _maven_project_tree_section(
                    result["output"], module["coordinate"]
                )
            except RuntimeError as exc:
                section_error = str(exc)
        target_tokens = (
            "com.rabbitmq:amqp-client", "metrics-graphite",
            "janusgraph-core", "nifi-graph-test-clients",
        )
        target_lines = [line.strip() for line in selected_tree.splitlines()
                        if any(token in line.lower() for token in target_tokens)]
        log_row = {
            "module_path": module["module_path"],
            "module_coordinate": module["coordinate"],
            "command": command,
            "reactor_mode": True,
            "returncode": result["returncode"],
            "selected_project_header": selected_header,
            "section_error": section_error,
            "selected_dependency_tree": selected_tree[-18000:],
            "target_evidence": target_lines[-100:],
            "reactor_output_tail": result["output"][-4000:],
            "reactor_output_characters": len(result["output"]),
            "reactor_output_truncated_for_parsing": False,
        }
        logs.append(log_row)
        if result["returncode"] != 0:
            raise MavenTreeResolutionError(
                "Maven reactor dependency:tree failed for " + module["module_path"]
                + ": " + result["output"][-5000:], logs
            )
        if section_error:
            raise MavenTreeResolutionError(
                section_error + "; reactor_output_tail=" + result["output"][-5000:], logs
            )
        components = _maven_components_from_tree(selected_tree)
        if not components:
            raise MavenTreeResolutionError(
                "Maven reactor dependency:tree returned no parseable components for "
                + module["module_path"] + "; selected_tree=" + selected_tree[-8000:], logs
            )
        snapshots[module["module_path"]] = {
            "components": sorted({item["purl"]: item["version"] for item in components}.items())
        }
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
    if not found:
        raise RuntimeError("npm ownership is unproven: package is not declared directly in the root manifest; refusing to add a speculative override")
    update = _run(["npm", "install", "--package-lock-only", "--ignore-scripts",
                   "--save-exact", f"{name}@{version}"], root, 900)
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
    """Create a CycloneDX inventory; Maven callers supply selected-module closure only.

    Syft remains the fallback for ecosystems whose resolved inventory is not
    captured by the Maven reactor snapshot. A supplied component list is an
    explicit scope boundary and must never be widened with a repository scan.
    """
    if extra_components is None:
        result = _run(["syft", "dir:" + str(root), "-o", "cyclonedx-json=" + str(output)], root, 900)
        if result["returncode"] != 0 or not output.is_file():
            raise RuntimeError("Syft SBOM generation failed: " + result["output"][-3000:])
        sbom = json.loads(output.read_bytes())
        components = sbom.get("components") or []
    else:
        components = []
        for item in extra_components:
            if not isinstance(item, dict) or not item.get("purl") or not item.get("version"):
                continue
            components.append(item)
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "serialNumber": "urn:uuid:" + str(__import__("uuid").uuid4()),
            "metadata": {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "component": {"type": "application", "name": "EOSA selected remediation scope"},
                "properties": [{"name": "eosa:sbom-scope", "value": "selected_remediation_modules"}],
            },
        }
    # Deduplicate by exact PURL/version while retaining every selected module
    # association as component properties.
    merged = {}
    for component in components:
        purl = component.get("purl")
        if not purl:
            continue
        key = (purl, str(component.get("version") or ""))
        if key not in merged:
            merged[key] = dict(component)
            merged[key]["properties"] = list(component.get("properties") or [])
        else:
            existing = merged[key]
            for prop in component.get("properties") or []:
                if prop not in existing["properties"]:
                    existing["properties"].append(prop)
    components = list(merged.values())
    sbom["components"] = components
    raw = json.dumps(sbom, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    output.write_bytes(raw)
    return sbom, {
        "file": output.name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "component_count": len(components),
        "format": "CycloneDX JSON",
        "scope": "selected_remediation_modules" if extra_components is not None else "repository_scan",
    }


def _selected_module_sbom_components(candidate_graph: dict, selected_modules: list[dict]) -> list[dict]:
    """Build the security inventory only from selected modules' resolved Maven closures."""
    components_by_identity = {}
    for module in selected_modules:
        module_path = module["module_path"]
        snapshot = candidate_graph.get(module_path)
        if not isinstance(snapshot, dict):
            raise RuntimeError("Selected module is missing from the candidate dependency graph: " + module_path)
        module_components = snapshot.get("components") or []
        if not module_components:
            raise RuntimeError("Selected module has no resolved dependency components for SBOM generation: " + module_path)
        for purl, version in module_components:
            if not purl or not version:
                raise RuntimeError("Selected module dependency closure contains an unresolved component: " + module_path)
            identity = (str(purl), str(version))
            component = components_by_identity.setdefault(identity, {
                "type": "library",
                "name": str(purl).rsplit("/", 1)[-1].split("@", 1)[0],
                "version": str(version),
                "purl": str(purl),
                "bom-ref": str(purl),
                "scope": "required",
                "properties": [],
            })
            property_value = {"name": "eosa:module-path", "value": module_path}
            if property_value not in component["properties"]:
                component["properties"].append(property_value)
    return list(components_by_identity.values())


def _osv_reassess(components: list[dict]) -> tuple[dict, dict]:
    """Reassess the exact scoped component inventory using the shared OSV client."""
    from scripts.osv_direct_query import query_inventory

    canonical_packages = []
    component_by_id = {}
    for index, component in enumerate(components):
        purl = component.get("purl")
        version = component.get("version")
        package_id = "component-" + str(index)
        canonical_packages.append({
            "package_id": package_id,
            "purl": purl,
            "version": str(version) if version is not None else None,
        })
        component_by_id[package_id] = component

    if len(canonical_packages) > 5000:
        report = {
            "queried_components": 0,
            "skipped_components": len(canonical_packages),
            "vulnerability_matches": [],
            "vulnerability_match_count": 0,
            "matches_truncated": False,
            "errors": ["Selected-module SBOM exceeds the 5000-component OSV query safety limit."],
            "rejected_components": [],
            "rejected_component_count": 0,
        }
        return report, _check("inconclusive", "Selected-module SBOM exceeds the configured OSV query safety limit.")

    direct_report = query_inventory({
        "assessment_id": "remediation-candidate",
        "source_commit": None,
        "canonical_packages": canonical_packages,
    })
    outcomes = direct_report.get("package_results") or []
    findings = []
    errors = []
    rejected = []
    queried = 0
    skipped = 0
    for outcome in outcomes:
        package_id = outcome.get("package_id")
        component = component_by_id.get(package_id) or {}
        status = outcome.get("query_status")
        if status == "queried":
            queried += 1
        else:
            skipped += 1
            detail = {
                "purl": component.get("purl"),
                "version": component.get("version"),
                "status": status,
                "error": outcome.get("reason"),
            }
            rejected.append(detail)
            if status == "query_failed":
                errors.append(str(outcome.get("reason") or "OSV query failed"))
        module_paths = sorted({
            str(prop.get("value"))
            for prop in (component.get("properties") or [])
            if isinstance(prop, dict)
            and prop.get("name") == "eosa:module-path"
            and prop.get("value")
        })
        for advisory in outcome.get("advisories") or []:
            findings.append({
                "purl": component.get("purl"),
                "version": component.get("version"),
                "module_paths": module_paths,
                "id": advisory.get("id"),
                "summary": str(advisory.get("summary") or "")[:500],
                "modified": advisory.get("modified"),
                "affected": advisory.get("affected") or [],
                "references": advisory.get("references") or [],
            })

    report = {
        "queried_components": queried,
        "skipped_components": skipped,
        "vulnerability_matches": findings[:1000],
        "vulnerability_match_count": len(findings),
        "matches_truncated": len(findings) > 1000,
        "errors": errors[:500],
        "rejected_components": rejected[:500],
        "rejected_component_count": len(rejected),
        "direct_query_summary": direct_report.get("summary") or {},
        "package_results": outcomes,
    }
    if findings:
        check = _check("failed", "Fresh OSV reassessment found " + str(len(findings)) + " advisory match(es) in the selected remediation dependency closure.")
    elif rejected:
        check = _check("inconclusive", "OSV reassessment was incomplete: " + str(len(rejected)) + " selected-scope component(s) did not receive a complete query outcome.")
    elif queried == 0:
        check = _check("inconclusive", "No versioned, OSV-queryable components were available in the selected remediation dependency closure.")
    else:
        check = _check("passed", "No OSV advisory matches returned for " + str(queried) + " components in the selected remediation dependency closure.")
    return report, check


def _assessment_occurrence_versions(occurrences: list[dict], module_path: str,
                                     package_purl: str, namespace: str | None = None,
                                     artifact: str | None = None) -> set[str]:
    """Resolve occurrence versions from PURL or Maven coordinates in graph path nodes.

    Graph Explorer path nodes can legitimately have null PURL/version fields while
    retaining a canonical Maven coordinate such as group:artifact:jar:version:scope.
    """
    from scripts.vulnerability_applicability import _purl_identity
    identity = _purl_identity(package_purl)
    versions: set[str] = set()
    for occurrence in occurrences:
        if str(occurrence.get("module_path") or occurrence.get("module_selector") or "") != module_path:
            continue
        for node in occurrence.get("nodes") or []:
            node_purl = str(node.get("purl") or "")
            node_version = str(node.get("version") or "")
            purl_matches = bool(node_purl and _purl_identity(node_purl) == identity)
            coordinate = str(node.get("coordinate") or "")
            coordinate_matches = False
            coordinate_version = ""
            if namespace and artifact and coordinate:
                parts = coordinate.split(":")
                # Maven coordinates use group:artifact:type:version:scope or
                # group:artifact:type:classifier:version:scope.
                if len(parts) in (5, 6):
                    coordinate_matches = parts[0] == namespace and parts[1] == artifact
                    if coordinate_matches:
                        coordinate_version = parts[-2]
            # PURL identity and version are independent evidence. A matching,
            # versionless PURL must not suppress the coordinate-version fallback.
            if purl_matches and coordinate and coordinate_matches is False:
                raise RuntimeError(
                    "Selected occurrence has conflicting PURL and Maven coordinate identity "
                    "in " + module_path + ": " + node_purl + " versus " + coordinate
                )
            matches = purl_matches or coordinate_matches
            resolved_version = node_version or (coordinate_version if coordinate_matches else "")
            if matches and resolved_version:
                versions.add(resolved_version)
    return versions


def _maven_assessment_baseline(dependency_context: dict, associated_modules: list[dict],
                              source_commit: str) -> dict:
    """Use the assessment's captured graph as the immutable pre-edit baseline."""
    captured = dependency_context.get("baseline_graphs") or {}
    baseline = {}
    for module in associated_modules:
        path = module["module_path"]
        item = captured.get(path)
        if not isinstance(item, dict):
            raise RuntimeError("Assessment graph baseline is missing for associated module " + path)
        if str(item.get("source_commit") or "").lower() != source_commit.lower():
            raise RuntimeError("Assessment graph baseline commit mismatch for " + path)
        if int(item.get("unmapped_dependency_count") or 0):
            raise RuntimeError("Assessment graph baseline contains unmapped dependency nodes for " + path)
        components = item.get("components") or []
        if not components:
            raise RuntimeError("Assessment graph baseline contains no resolved components for " + path)
        baseline[path] = {"components": sorted({(str(row[0]), str(row[1])) for row in components})}
    return baseline


def _verify_maven_occurrence_targets(package: dict, candidate: str, dependency_context: dict,
                                    original_graph: dict, candidate_graph: dict, graph_diff: dict,
                                    selected_modules: list[dict], associated_modules: list[dict]) -> dict:
    """Verify selected occurrences move to candidate and omitted occurrences stay unchanged."""
    from scripts.vulnerability_applicability import _purl_identity
    target_identity = _purl_identity(str(package.get("purl") or ""))
    package_namespace = str(package.get("namespace") or package.get("group") or "")
    package_name = str(package.get("name") or package.get("artifact_id") or "")
    selected = {item["module_path"] for item in selected_modules}
    worker_scope = {item["module_path"] for item in associated_modules}
    if not selected or worker_scope != selected:
        raise RuntimeError(
            "Worker module scope must contain exactly the selected remediation modules; "
            + "selected=" + repr(sorted(selected)) + "; worker_scope=" + repr(sorted(worker_scope))
        )
    occurrences = dependency_context.get("associated_occurrences") or []
    if not occurrences:
        raise RuntimeError("Assessment contains no occurrence-level baseline evidence")
    baseline_by_module = {}
    for occurrence in occurrences:
        module = str(occurrence.get("module_path") or occurrence.get("module_selector") or "")
        status = str(occurrence.get("resolution_status") or "unknown").lower()
        versions = _assessment_occurrence_versions(
            [occurrence], module, str(package.get("purl") or ""),
            package_namespace, package_name
        )
        if module not in selected or status != "selected" or not versions:
            raise RuntimeError("Selected-module assessment baseline lacks selected package-version evidence for occurrence in " + (module or "unknown module"))
        baseline_by_module.setdefault(module, []).append({"status": status, "versions": sorted(versions),
                                                          "occurrence_index": occurrence.get("occurrence_index")})
    missing = selected - set(baseline_by_module)
    if missing:
        raise RuntimeError("Assessment baseline is missing selected modules: " + ", ".join(sorted(missing)))
    results = {}
    for module in sorted(selected):
        original_components = original_graph.get(module, {}).get("components", [])
        baseline_resolved = sorted({
            version for purl, version in original_components
            if _purl_identity(purl) == target_identity
        })
        expected_installed = sorted({
            version
            for occurrence in baseline_by_module[module]
            for version in occurrence["versions"]
        })
        if baseline_resolved != expected_installed:
            raise RuntimeError(
                "Pre-edit Maven effective graph does not match the selected occurrence's installed-version baseline for "
                + module + "; Maven resolved=" + repr(baseline_resolved)
                + "; assessment selected occurrences=" + repr(expected_installed)
            )
        components = candidate_graph.get(module, {}).get("components", [])
        resolved = sorted({version for purl, version in components if _purl_identity(purl) == target_identity})
        if resolved != [candidate]:
            raise RuntimeError("Selected module " + module + " did not resolve exactly candidate " + candidate + "; observed=" + repr(resolved))
        results[module] = {
            "selected": True,
            "baseline_occurrences": baseline_by_module[module],
            "pre_edit_maven_resolved_versions": baseline_resolved,
            "candidate_resolved_versions": resolved,
            "expected_installed": expected_installed,
            "expected_candidate": candidate,
        }
    unexpected = {}
    for module, diff in graph_diff.items():
        changes = []
        for item in diff.get("added", []):
            if _purl_identity(item.get("purl", "")) != target_identity or item.get("version") != candidate:
                changes.append({"kind": "added", **item})
        for item in diff.get("removed", []):
            if _purl_identity(item.get("purl", "")) != target_identity:
                changes.append({"kind": "removed", **item})
        for item in diff.get("version_changes", []):
            if _purl_identity(item.get("purl", "")) != target_identity or item.get("to") != candidate:
                changes.append({"kind": "version_changed", **item})
        if changes:
            unexpected[module] = changes
    if unexpected:
        raise RuntimeError("Candidate graph contains unrelated dependency changes: " + json.dumps(unexpected)[:4000])
    return {"status": "passed", "selected_modules": sorted(selected),
            "worker_scope": "selected_modules_only", "candidate_version": candidate,
            "occurrence_results": results, "unexpected_graph_changes": unexpected,
            "summary": "The pre-edit selected-module Maven reactor graph matched the assessment's installed occurrence versions; the post-edit graph resolves the candidate and no unrelated effective dependency changes were detected."}



def _maven_ownership_gate_evidence(rows: list[dict]) -> tuple[str, list[str]]:
    """Render upstream Maven provenance separately from the consumer-side edit point."""
    evidence: list[str] = []
    upstream_coordinates = []
    selected_modules = []
    for row in rows:
        trace = row.get("maven_declaration_trace") or {}
        owner = (trace.get("actual_version_owner") or {}).get("upstream_declaration") or {}
        if owner:
            coordinate = str(owner.get("coordinate") or "unknown artifact")
            upstream_coordinates.append(coordinate)
            evidence.extend([
                "Upstream declaration source: " + coordinate + " POM.",
                "Dependency: " + str(owner.get("dependency") or "target dependency"),
                "Declared upstream version: " + str(owner.get("version_expression") or "not recorded"),
                "Resolved upstream version: " + str(owner.get("resolved_version") or "not established"),
                "Version property: " + str(owner.get("property_reference") or "literal/unresolved expression"),
                "Upstream source editability: external dependency POM; EOSA does not modify that artifact's source.",
            ])
        else:
            evidence.append("Upstream dependency declaration: not established.")
        boms = trace.get("imported_boms") or []
        if boms:
            evidence.append("Imported BOMs inspected: " + "; ".join(
                str(item.get("group_id")) + ":" + str(item.get("artifact_id")) + ":" +
                str(item.get("resolved_version"))
                for item in boms
            ) + ".")
        else:
            evidence.append("Imported BOMs inspected: none recorded.")
        selected = ", ".join(row.get("selected_modules") or [])
        selected_modules.extend(row.get("selected_modules") or [])
        evidence.extend([
            "Consumer-side edit location: " + str(row.get("pom") or "unknown POM"),
            "Consumer-side edit strategy: " + str(row.get("change_type") or "not established"),
            "Candidate version proposed for selected consumer: " + str(row.get("candidate_version") or "not recorded"),
        ])
        preflight = trace.get("occurrence_preflight") or {}
        evidence.append(
            "Selected occurrence preflight: " + str(preflight.get("selected_occurrences", "unknown")) +
            " occurrence(s); all at installed version=" + str(preflight.get("all_selected_at_installed_version", False)) +
            "; enumeration complete=" + str(preflight.get("enumeration_complete", False)) + "."
        )
        scope = trace.get("consumer_scope") or {}
        evidence.append(
            "Override scope: " + str(scope.get("override_scope") or "not established") +
            "; selected POM reactor inheritors=" + str(len(scope.get("reactor_inheritors") or [])) + "."
        )
        collateral = trace.get("collateral_path_declarations") or []
        if collateral:
            for item in collateral:
                evidence.append(
                    "Collateral path declaration (not selected-module owner): " +
                    str(item.get("pom") or "unknown POM") + " uses " +
                    str(item.get("version_expression") or "an unspecified version expression") +
                    "; controls selected consumer=" + str(item.get("controls_selected_consumer")) + "."
                )
        else:
            evidence.append("Collateral path declarations: none found.")
        evidence.append("Collateral assessment: " + str(trace.get("consumer_assessment") or "not recorded") + ".")
        if selected:
            evidence.append("Selected module(s): " + selected + ".")
    owner_label = ", ".join(sorted(set(upstream_coordinates))) or "upstream owner not established"
    scope_label = ", ".join(sorted(set(selected_modules))) or "selected module scope not recorded"
    summary = (
        "Upstream declaration provenance was traced to " + owner_label +
        "; the proposed edit is a separate consumer-side override scoped to " + scope_label + "."
    )
    return summary, evidence


def _maven_failure_excerpt(output: str, limit: int = 1500) -> str:
    """Extract actionable Maven failure diagnostics within the API evidence limit."""
    lines = [line.rstrip() for line in str(output or "").splitlines()]
    markers = (
        "[ERROR]", "BUILD FAILURE", "Failed to execute goal",
        "Compilation failure", "Could not resolve", "Non-resolvable",
        "Failure to find", "The following artifacts could not be resolved",
        "Reactor Summary",
    )
    selected = []
    seen = set()
    for line in lines:
        if any(marker.lower() in line.lower() for marker in markers):
            normalized = line.strip()
            if normalized and normalized not in seen:
                selected.append(normalized)
                seen.add(normalized)
    excerpt = "\n".join(selected[-30:]) if selected else "\n".join(lines[-20:])
    if len(excerpt) > limit:
        excerpt = excerpt[-limit:]
    return excerpt or "Maven returned a non-zero exit code without diagnostic output."


def _maven_test_report_evidence(report: Path, root: Path) -> dict:
    """Parse one Surefire/Failsafe XML report into auditable test-case evidence."""
    suite = ET.parse(report).getroot()
    module_path = str(report.parent.parent.parent.relative_to(root))
    cases = []
    for case in suite.iter():
        if _xml_local(case) != "testcase":
            continue
        failure = next((child for child in list(case)
                        if _xml_local(child) in {"failure", "error"}), None)
        skipped = next((child for child in list(case)
                        if _xml_local(child) == "skipped"), None)
        result = "failed" if failure is not None else ("skipped" if skipped is not None else "passed")
        detail = ""
        if failure is not None:
            detail = (failure.attrib.get("message") or failure.text or "").strip()
            detail = detail[:4000]
        elif skipped is not None:
            detail = (skipped.attrib.get("message") or skipped.text or "").strip()[:1000]
        cases.append({
            "class_name": case.attrib.get("classname") or suite.attrib.get("name") or "",
            "test_case": case.attrib.get("name") or "(unnamed test)",
            "result": result,
            "duration_seconds": float(case.attrib.get("time") or 0),
            "detail": detail,
            "report_file": str(report.relative_to(root)),
        })
    return {
        "module_path": module_path,
        "report_file": str(report.relative_to(root)),
        "suite_name": suite.attrib.get("name") or "",
        "cases": cases,
        "totals": {
            "tests": int(suite.attrib.get("tests", len(cases))),
            "failures": int(suite.attrib.get("failures", sum(c["result"] == "failed" for c in cases))),
            "errors": int(suite.attrib.get("errors", 0)),
            "skipped": int(suite.attrib.get("skipped", sum(c["result"] == "skipped" for c in cases))),
        },
    }


def _maven_module_declares_tests(root: Path, module: dict) -> dict:
    """Conservatively determine whether a module declares conventional Maven tests."""
    module_root = root / module["module_path"]
    test_roots = [
        module_root / "src" / "test" / "java",
        module_root / "src" / "test" / "kotlin",
        module_root / "src" / "test" / "scala",
        module_root / "src" / "it",
    ]
    existing = [str(path.relative_to(root)) for path in test_roots if path.is_dir()]
    pom = ET.parse(module_root / "pom.xml").getroot()
    packaging = next(((item.text or "").strip() for item in pom
                      if _xml_local(item) == "packaging"), "jar")
    return {
        "test_source_directories": existing,
        "packaging": packaging or "jar",
        "tests_declared": bool(existing),
        "discovery_basis": "conventional_test_source_directories",
    }


def _maven_build_and_test_selected_modules(root: Path, selected_modules: list[dict]) -> tuple[list[dict], list[dict], dict, dict]:
    """Build selected modules and retain per-test-case Surefire/Failsafe evidence."""
    checks = {}
    build_results = []
    test_results = []
    _log(f"Step 5/7: building and testing {len(selected_modules)} selected remediation module(s).")
    for module in selected_modules:
        module_path = module["module_path"]
        _log("Building selected remediation module: " + module_path)
        build_command = _maven_reactor_command(root, module, ["-DskipTests", "install"])
        build = _run(build_command, root, 3600)
        build_results.append({
            "module_path": module_path, "command": build_command,
            "reactor_mode": True, "returncode": build["returncode"],
            "output": build["output"][-10000:],
            "failure_excerpt": _maven_failure_excerpt(build["output"]) if build["returncode"] != 0 else "",
        })
        if build["returncode"] != 0:
            test_results.append({
                "module_path": module_path, "status": "not_run",
                "reason": "Selected-module package build failed; unit tests were not started.",
                "reports": 0, "test_cases": [],
                "totals": {"tests": 0, "failures": 0, "errors": 0, "skipped": 0},
            })
            continue

        discovery = _maven_module_declares_tests(root, module)
        _log("Running reactor-aware Maven tests for selected remediation module: " + module_path)
        # clean prevents stale XML reports from being mistaken for evidence from this run.
        test_command = _maven_reactor_command(root, module, ["clean", "test"], also_make=False)
        tests = _run(test_command, root, 3600)
        reports = []
        report_paths = sorted(set(
            list(root.glob("**/target/surefire-reports/TEST-*.xml")) +
            list(root.glob("**/target/failsafe-reports/TEST-*.xml"))
        ))
        for report in report_paths:
            try:
                parsed = _maven_test_report_evidence(report, root)
                parsed["scope"] = (
                    "selected_module" if parsed["module_path"] == module_path
                    else "reactor_prerequisite"
                )
                reports.append(parsed)
            except (ET.ParseError, ValueError, OSError) as exc:
                reports.append({
                    "module_path": str(report.parent.parent.parent.relative_to(root)),
                    "report_file": str(report.relative_to(root)),
                    "scope": "unknown",
                    "parse_error": str(exc)[:1000],
                    "cases": [],
                    "totals": {"tests": 0, "failures": 0, "errors": 1, "skipped": 0},
                })
        selected_reports = [item for item in reports if item.get("scope") == "selected_module"]
        selected_cases = [case for item in selected_reports for case in item.get("cases", [])]
        totals = {
            key: sum(item.get("totals", {}).get(key, 0) for item in selected_reports)
            for key in ("tests", "failures", "errors", "skipped")
        }
        prerequisite_cases = [
            {"module_path": item["module_path"], **case}
            for item in reports if item.get("scope") == "reactor_prerequisite"
            for case in item.get("cases", [])
        ]
        if tests["returncode"] != 0:
            status = "command_failed"
        elif totals["failures"] or totals["errors"]:
            status = "failed"
        elif totals["tests"]:
            status = "passed"
        elif not discovery["tests_declared"]:
            status = "no_tests_defined"
        else:
            status = "evidence_incomplete"
        test_results.append({
            "module_path": module_path,
            "status": status,
            "command": test_command,
            "reactor_mode": True,
            "returncode": tests["returncode"],
            "discovery": discovery,
            "reports": len(selected_reports),
            "totals": totals,
            "test_cases": selected_cases,
            "reactor_prerequisite_evidence": {
                "test_case_count": len(prerequisite_cases),
                "test_cases": prerequisite_cases,
                "reports": [item for item in reports if item.get("scope") == "reactor_prerequisite"],
            },
            "report_parse_errors": [
                item for item in reports if item.get("parse_error")
            ],
            "output": tests["output"][-10000:],
        })

    failed_builds = [item for item in build_results if item["returncode"] != 0]
    build_failed = bool(failed_builds)
    if failed_builds:
        first_failure = failed_builds[0]
        build_summary = (
            "Maven install failed for selected module " + first_failure["module_path"] +
            " (exit " + str(first_failure["returncode"]) + "). " +
            first_failure["failure_excerpt"]
        )[:2000]
        build_evidence = [
            ("module=" + item["module_path"] + "; exit_code=" + str(item["returncode"]) +
             "; command=" + " ".join(item["command"]) + "\n" + item["failure_excerpt"])[:2000]
            for item in failed_builds
        ]
    else:
        build_summary = (
            "Selected-module Maven install builds (with required reactor prerequisites): " +
            str(len(build_results)) + " modules; failures=0."
        )
        build_evidence = [
            ("module=" + item["module_path"] + "; command=" + " ".join(item["command"]) +
             "; exit_code=0; BUILD SUCCESS")[:2000] for item in build_results
        ]
    checks["build"] = _check("failed" if build_failed else "passed", build_summary, build_evidence)

    statuses = [item.get("status") for item in test_results]
    if any(status in {"failed", "command_failed"} for status in statuses):
        test_status = "failed"
    elif any(status == "not_run" for status in statuses):
        test_status = "not_run"
    elif any(status == "evidence_incomplete" for status in statuses):
        test_status = "inconclusive"
    elif statuses and all(status == "no_tests_defined" for status in statuses):
        test_status = "no_tests_defined"
    elif any(status == "no_tests_defined" for status in statuses):
        test_status = "passed_with_warnings"
    elif statuses and all(status == "passed" for status in statuses):
        test_status = "passed"
    else:
        test_status = "inconclusive"

    selected_test_count = sum(item.get("totals", {}).get("tests", 0) for item in test_results)
    selected_report_count = sum(item.get("reports", 0) for item in test_results)
    prerequisite_test_count = sum(
        item.get("reactor_prerequisite_evidence", {}).get("test_case_count", 0)
        for item in test_results
    )
    summary = (
        "Selected-module tests: modules=" + str(len(test_results)) +
        "; reports=" + str(selected_report_count) +
        "; test_cases=" + str(selected_test_count) +
        "; reactor_prerequisite_test_cases=" + str(prerequisite_test_count) +
        "; no_tests_defined=" + str(statuses.count("no_tests_defined")) +
        "; evidence_incomplete=" + str(statuses.count("evidence_incomplete")) + "."
    )
    # Full structured per-case records remain in the result artifact; the API gate
    # evidence carries concise module-level summaries to stay within its contract.
    gate_evidence = []
    for item in test_results:
        gate_evidence.append(json.dumps({
            "module_path": item["module_path"],
            "status": item["status"],
            "command": item.get("command"),
            "discovery": item.get("discovery"),
            "totals": item.get("totals"),
            "test_cases": item.get("test_cases"),
            "reactor_prerequisite_evidence": item.get("reactor_prerequisite_evidence"),
            "report_parse_errors": item.get("report_parse_errors"),
        }, sort_keys=True))
    checks["unit_tests"] = _check(test_status, summary, gate_evidence)
    return build_results, test_results, checks["build"], checks["unit_tests"]


def _log(message: str) -> None:
    """Emit a concise, human-readable execution milestone to GitHub Actions logs."""
    print("[EOSA] " + message, flush=True)


def _capture_remediation_patch(root: Path, source_commit: str, checks: dict, evidence: dict) -> str:
    """Capture the validated diff while the temporary source checkout still exists."""
    required = ("advisory_eligibility", "ownership", "execution_integrity",
                "dependency_resolution", "dependency_conflicts", "build", "unit_tests")
    if not all(
        (checks.get(name) or {}).get("status") == "passed"
        or (name == "unit_tests" and (checks.get(name) or {}).get("status") in {"passed_with_warnings", "no_tests_defined"})
        for name in required
    ):
        return ""
    patch_result = _run(
        ["git", "diff", "--binary", "--no-ext-diff", source_commit, "--"],
        root, 60, output_limit=None,
    )
    if patch_result["returncode"] != 0:
        raise RuntimeError("Could not capture the validated remediation patch: " + patch_result["output"][-2000:])
    patch = patch_result["output"]
    if not patch.strip():
        raise RuntimeError("Compatibility gates passed but the worker produced no remediation patch")
    patch_bytes = patch.encode("utf-8")
    if len(patch_bytes) > 4 * 1024 * 1024:
        raise RuntimeError("Validated remediation patch exceeds the 4 MiB integration limit")
    evidence["remediation_patch"] = {
        "format": "git-diff-binary-v1",
        "sha256": hashlib.sha256(patch_bytes).hexdigest(),
        "bytes": len(patch_bytes),
        "scope": "selected_modules_only",
    }
    return patch


def execute(job: dict, state: dict | None = None) -> dict:
    job_id, candidate = job["job_id"], job["candidate_version"]
    source_commit = job["source_commit"]
    repository = _safe_repo(job["source_repository"])
    package = job["package"]
    ecosystem = str(package.get("ecosystem") or package.get("type") or "").lower()
    state = state if state is not None else {}
    checks: dict[str, dict] = state.setdefault("checks", {})
    resolved_components: list[dict] = []
    evidence: dict = state.setdefault("evidence", {})
    evidence.update({"source_repository": repository, "source_commit": source_commit,
                     "candidate_version": candidate, "ecosystem": ecosystem})
    _log(f"Starting compatibility execution for job {job_id}; candidate={candidate}; source={repository}@{source_commit}.")
    with tempfile.TemporaryDirectory(prefix="eosa-compat-") as temporary:
        _log("Step 1/7: checking out the pinned source repository and verifying the exact commit.")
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

        _log(f"Source checkout verified at {actual}. Detected ecosystem: {ecosystem}.")
        _log("GATE 1 — validating exact package/advisory identity and candidate applicability.")
        from scripts.remediation.eligibility import evaluate_remediation_eligibility
        try:
            eligibility = evaluate_remediation_eligibility(package, candidate, job.get("advisory_evidence") or [])
        except Exception as exc:
            raise GateExecutionError("advisory_eligibility", "inconclusive", str(exc)) from exc
        advisory_status = "passed" if eligibility.get("eligible") else (
            "failed" if eligibility.get("status") in {"not_eligible", "affected"} else "inconclusive")
        checks["advisory_eligibility"] = _check(advisory_status,
            eligibility.get("reason") or "Advisory eligibility evaluated.", [json.dumps(eligibility)[:1800]])
        evidence["gate_1_advisory"] = {"status": advisory_status, **eligibility}
        if not eligibility.get("eligible"):
            raise GateExecutionError("advisory_eligibility", advisory_status,
                str(eligibility.get("reason") or "Advisory evidence did not establish installed impact and candidate safety"))
        _log("GATE 1 PASSED — advisory impact and candidate safety established.")
        if ecosystem in {"maven", "mvn"} or str(package.get("purl") or "").startswith("pkg:maven/"):
            dependency_context = job.get("dependency_context") or {}
            selected_modules = _selected_maven_modules(root, dependency_context)
            associated_modules = _associated_maven_modules(root, dependency_context)
            evidence["canonical_module_scope"] = {
                "selected_modules": [item["module_path"] for item in selected_modules],
                "all_associated_modules": [item["module_path"] for item in associated_modules],
                "associated_occurrences": dependency_context.get("associated_occurrences") or [],
                "path_enumeration": dependency_context.get("path_enumeration") or {},
            }
            _log("Step 2/7: validating the immutable assessment graph and capturing the selected module's pre-edit Maven dependency tree.")
            assessment_graph = _maven_assessment_baseline(
                dependency_context, associated_modules, source_commit
            )
            evidence["assessment_dependency_graph"] = assessment_graph
            evidence["assessment_dependency_graph_source"] = "immutable_assessment_normalized_graph_snapshot"
            # Gate 3 compares like with like: the assessment graph may retain
            # multiple observed/conflict-loser versions, while Maven dependency:tree
            # reports the effective reactor graph. Capture the selected module's
            # effective graph before editing, using the exact same reactor command
            # and parser that will be used for the candidate graph.
            try:
                original_graph, original_logs = _maven_module_snapshot(root, selected_modules)
            except MavenTreeResolutionError as exc:
                evidence["original_dependency_resolution"] = {"modules": exc.module_logs}
                raise GateExecutionError(
                    "execution_integrity", "inconclusive",
                    "Pre-edit Maven baseline could not be captured for the selected module: " + str(exc)
                ) from exc
            evidence["original_dependency_graph"] = original_graph
            evidence["original_dependency_graph_source"] = "pre_edit_selected_module_maven_reactor_dependency_tree"
            evidence["original_dependency_resolution"] = original_logs
            evidence["remediation_eligibility"] = eligibility
            _log("GATE 2 — proving Maven declaration/property ownership and checking all collateral consumers before candidate edits.")
            try:
                update, update_evidence = _update_maven(root, package, candidate, dependency_context)
            except Exception as exc:
                _log("GATE 2 INCONCLUSIVE — " + str(exc))
                raise GateExecutionError("ownership", "inconclusive", str(exc)) from exc
            ownership_rows = update_evidence.get("maven_declarations") or []
            ownership_summary, ownership_evidence = _maven_ownership_gate_evidence(ownership_rows)
            checks["ownership"] = _check("passed", ownership_summary, ownership_evidence)
            evidence["gate_2_ownership"] = {"status": "passed", **update_evidence}
            evidence["candidate_update"] = update["output"][-10000:]
            evidence.update(update_evidence)
            _log("GATE 2 PASSED — candidate source edit applied only after ownership preflight.")
            _log("Step 4/7: resolving the post-edit candidate dependency graph and comparing it with the pre-edit Maven reactor baseline.")
            try:
                candidate_graph, candidate_logs = _maven_module_snapshot(root, associated_modules)
            except MavenTreeResolutionError as exc:
                module_diagnostics = {
                    str(item.get("module_path") or "unknown"): {
                        "command": item.get("command"),
                        "reactor_mode": item.get("reactor_mode"),
                        "selected_project_header": item.get("selected_project_header"),
                        "section_error": item.get("section_error"),
                        "returncode": item.get("returncode"),
                        "candidate_component_count": 0,
                        "target_dependency_tree_lines": item.get("target_evidence") or [],
                        "selected_dependency_tree_excerpt": item.get("selected_dependency_tree") or "",
                        "reactor_output_tail": item.get("reactor_output_tail") or "",
                    }
                    for item in exc.module_logs
                }
                evidence["candidate_dependency_resolution"] = {"modules": exc.module_logs}
                evidence["gate_3_failure_diagnostics"] = {
                    "error": str(exc),
                    "modules": module_diagnostics,
                    "target_dependency_tree_lines": {
                        path: item.get("target_dependency_tree_lines") or []
                        for path, item in module_diagnostics.items()
                    },
                }
                _log("GATE 3 EXECUTION INTEGRITY FAILED — " + str(exc))
                raise GateExecutionError("execution_integrity", "failed", str(exc)) from exc
            evidence["candidate_dependency_graph"] = candidate_graph
            evidence["candidate_dependency_resolution"] = candidate_logs
            graph_diff = _diff_maven_snapshots(original_graph, candidate_graph)
            evidence["dependency_graph_diff"] = graph_diff
            checks["dependency_resolution"] = _check("passed", "Maven dependency trees resolved for all associated affected modules, including omitted/conflicting occurrences.", [json.dumps(candidate_logs)[:12000]])
            try:
                integrity = _verify_maven_occurrence_targets(
                    package, candidate, dependency_context, original_graph, candidate_graph,
                    graph_diff, selected_modules, associated_modules
                )
            except Exception as exc:
                module_diagnostics = {}
                for item in candidate_logs.get("modules", []):
                    module_path = str(item.get("module_path") or "unknown")
                    module_diagnostics[module_path] = {
                        "command": item.get("command"),
                        "reactor_mode": item.get("reactor_mode"),
                        "selected_project_header": item.get("selected_project_header"),
                        "returncode": item.get("returncode"),
                        "candidate_component_count": len(
                            (candidate_graph.get(module_path) or {}).get("components") or []
                        ),
                        "target_dependency_tree_lines": item.get("target_evidence") or [],
                        "selected_dependency_tree_excerpt": item.get("selected_dependency_tree") or "",
                        "reactor_output_tail": item.get("reactor_output_tail") or "",
                    }
                target_diagnostics = {
                    module_path: item.get("target_dependency_tree_lines", [])
                    for module_path, item in module_diagnostics.items()
                }
                evidence["gate_3_failure_diagnostics"] = {
                    "error": str(exc),
                    "modules": module_diagnostics,
                    "target_dependency_tree_lines": target_diagnostics,
                }
                detail = str(exc) + "; target dependency-tree evidence=" + json.dumps(target_diagnostics, sort_keys=True)[:3000]
                _log("GATE 3 EXECUTION INTEGRITY FAILED — " + detail)
                raise GateExecutionError("execution_integrity", "failed", detail) from exc
            evidence["gate_3_execution_integrity"] = integrity
            checks["execution_integrity"] = _check("passed", integrity["summary"], [json.dumps(integrity)[:1800]])
            changed = any(bool(item["added"] or item["removed"] or item["version_changes"]) for item in graph_diff.values())
            checks["dependency_conflicts"] = _check("passed", "Only the intended candidate package change was observed." if changed else "No dependency graph changes were required.", [json.dumps(graph_diff)[:12000]])
            _log("GATE 3 GRAPH INTEGRITY PASSED — candidate resolution verified; unexplained graph changes rejected.")
            _log("Step 5/7: building and testing selected remediation modules only.")
            build_results, test_results, build_check, test_check = _maven_build_and_test_selected_modules(
                root, selected_modules
            )
            checks["build"] = build_check
            checks["unit_tests"] = test_check
            evidence["unit_test_results"] = test_results
            evidence["build_results"] = build_results
        elif ecosystem == "npm" or str(package.get("purl") or "").startswith("pkg:npm/"):
            _log("GATE 2 — proving direct manifest ownership before npm lockfile update.")
            try:
                update = _update_npm(root, package, candidate)
            except Exception as exc:
                raise GateExecutionError("ownership", "inconclusive", str(exc)) from exc
            evidence["candidate_update"] = update["output"][-10000:]
            checks["ownership"] = _check("passed", "Package is directly declared in the root manifest; speculative overrides are disabled.", ["package.json"])
            evidence["gate_2_ownership"] = {"status": "passed", "manifest": "package.json", "ownership": "direct"}
            install = _run(["npm", "ci", "--ignore-scripts"], root, 1800)
            checks["dependency_resolution"] = _check("passed" if install["returncode"] == 0 else "failed",
                "npm ci completed." if install["returncode"] == 0 else "npm dependency installation failed.",
                [install["output"][-10000:]])
            checks["dependency_conflicts"] = _check("passed" if install["returncode"] == 0 else "failed",
                "npm lockfile installation completed; npm reported no fatal resolution error.",
                [install["output"][-5000:]])
            lock_path = root / "package-lock.json"
            if not lock_path.is_file():
                raise RuntimeError("npm execution integrity is inconclusive: package-lock.json is missing")
            lock = json.loads(lock_path.read_text())
            package_name = str(package.get("name") or "")
            if str(package.get("namespace") or "").startswith("@") and not package_name.startswith("@"):
                package_name = str(package["namespace"]).rstrip("/") + "/" + package_name
            resolved = [value.get("version") for key, value in (lock.get("packages") or {}).items()
                        if key == "node_modules/" + package_name and isinstance(value, dict)]
            if resolved != [candidate]:
                raise RuntimeError("npm candidate lockfile did not resolve exactly the requested version; observed=" + repr(resolved))
            checks["execution_integrity"] = _check("passed", "package-lock.json resolves the direct package to the requested candidate.", [candidate])
            evidence["gate_3_execution_integrity"] = {"status": "passed", "resolved_version": candidate}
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

        _log("Step 6/6: compatibility checks completed; preparing structured engineering evidence for EOSA.")
        evidence["tool_versions"] = {
            name: _run(command, root, 30)["output"].strip()[:500]
            for name, command in (("git", ["git", "--version"]),
                                  ("maven", ["mvn", "-version"]) if ecosystem.startswith("maven")
                                  else ("npm", ["npm", "--version"]))
        }
        _log("Step 7/7: capturing the validated remediation patch before the temporary checkout is removed.")
        remediation_patch = _capture_remediation_patch(root, source_commit, checks, evidence)
    return {"candidate_version": candidate, "source_commit": source_commit,
            "checks": checks, "evidence": evidence,
            "remediation_patch": remediation_patch}


def main() -> int:
    document_file = os.environ.get("EOSA_JOB_DOCUMENT_FILE")
    job = (json.loads(Path(document_file).read_text()) if document_file
           else json.loads(os.environ["EOSA_JOB_DOCUMENT"]))
    state = {"checks": {}, "evidence": {}}
    try:
        result = execute(job, state)
    except Exception as exc:
        checks = state["checks"]
        evidence = state["evidence"]
        defaults = {
            "advisory_eligibility": _check("not_run", "Advisory gate did not run."),
            "ownership": _check("not_run", "Ownership gate did not run."),
            "execution_integrity": _check("not_run", "Execution integrity gate did not run."),
            "dependency_resolution": _check("not_run", "Dependency resolution did not run."),
            "dependency_conflicts": _check("not_run", "Conflict analysis did not run."),
            "build": _check("not_run", "Build did not run."),
            "unit_tests": _check("not_run", "Tests did not run."),
        }
        for name, value in defaults.items():
            checks.setdefault(name, value)
        if isinstance(exc, GateExecutionError):
            gate_evidence = []
            if exc.gate == "execution_integrity":
                diagnostics = evidence.get("gate_3_failure_diagnostics") or {}
                for module_path, item in (diagnostics.get("modules") or {}).items():
                    gate_evidence.extend([
                        "Maven project section: " + str(item.get("selected_project_header") or "not found"),
                        "Reactor-aware command: " + " ".join(item.get("command") or []),
                        "Parsed candidate component count: " + str(item.get("candidate_component_count", 0)),
                        "Target dependency-tree lines: " + (
                            " | ".join(item.get("target_dependency_tree_lines") or [])
                            if item.get("target_dependency_tree_lines") else "No target/path lines found in selected project tree."
                        ),
                    ])
                    excerpt = str(item.get("selected_dependency_tree_excerpt") or "")
                    if excerpt:
                        gate_evidence.append("Selected project dependency-tree excerpt: " + excerpt[-10000:])
                    elif item.get("reactor_output_tail"):
                        gate_evidence.append("Maven reactor output tail: " + str(item.get("reactor_output_tail"))[-5000:])
            checks[exc.gate] = _check(exc.status, str(exc), gate_evidence)
            evidence["stopped_at_gate"] = exc.gate
            _log("TERMINAL " + exc.gate.upper() + " " + exc.status.upper() + " — " + str(exc))
        else:
            checks.setdefault("dependency_resolution", _check("inconclusive", str(exc)))
            evidence["execution_error"] = str(exc)[:2000]
        result = {"candidate_version": job.get("candidate_version"),
                  "source_commit": job.get("source_commit"),
                  "checks": checks, "evidence": evidence}
    result_file = os.environ.get("EOSA_RESULT_FILE")
    if result_file:
        result_path = Path(result_file)
        result_path.write_text(json.dumps(result, indent=2, sort_keys=True))
        test_rows = (result.get("evidence") or {}).get("unit_test_results") or []
        lines = ["# EOSA remediation test evidence", "",
                 "Source commit: " + str(result.get("source_commit") or "not supplied"), "",
                 "Individual test cases are parsed from Maven Surefire/Failsafe XML reports.", ""]
        for module in test_rows:
            lines += ["## " + str(module.get("module_path") or "Unknown module"), "",
                      "Status: **" + str(module.get("status") or "unknown").upper() + "**", "",
                      "Command: `" + " ".join(module.get("command") or []) + "`", "",
                      "Test discovery: " + json.dumps(module.get("discovery") or {}, sort_keys=True), "",
                      "| Test class | Test case | Result | Duration (s) | Detail |",
                      "|---|---|---|---:|---|"]
            for case in module.get("test_cases") or []:
                clean = lambda value: str(value or "").replace("|", "\\|").replace("\\n", " ")
                lines.append("| " + clean(case.get("class_name")) + " | " +
                             clean(case.get("test_case")) + " | " +
                             clean(case.get("result")) + " | " +
                             str(case.get("duration_seconds", 0)) + " | " +
                             clean(case.get("detail")) + " |")
            totals = module.get("totals") or {}
            lines += ["", "Totals: tests={tests}, failures={failures}, errors={errors}, skipped={skipped}.".format(**{
                key: totals.get(key, 0) for key in ("tests", "failures", "errors", "skipped")
            }), ""]
            prerequisite = (module.get("reactor_prerequisite_evidence") or {}).get("test_cases") or []
            if prerequisite:
                lines += ["### Reactor prerequisite test cases (not attributed to selected module)", "",
                          "| Module | Test class | Test case | Result |",
                          "|---|---|---|---|"]
                for case in prerequisite:
                    lines.append("| " + clean(case.get("module_path")) + " | " +
                                 clean(case.get("class_name")) + " | " +
                                 clean(case.get("test_case")) + " | " +
                                 clean(case.get("result")) + " |")
                lines.append("")
        result_path.with_name("test-evidence.md").write_text("\\n".join(lines) + "\\n")
    _log("Compatibility execution reached a terminal state; structured result is ready for the workflow submission step.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
