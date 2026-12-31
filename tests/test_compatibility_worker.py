import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.remediation import worker
from scripts.remediation.compatibility import evaluate_compatibility


class CompatibilityWorkerUnitTests(unittest.TestCase):
    def _dependency_context(self):
        return {
            "package_id": "canonical-package-id",
            "purl": "pkg:maven/org.example/library@1.0.0",
            "module_associations": [{"module_selector": "."}],
            "selected_paths": [{"module_path": ".", "nodes": [{"purl": "pkg:maven/org.example/library@1.0.0"}]}]
        }

    def test_canonical_context_requires_selected_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError, "selected paths"):
                worker._selected_maven_modules(Path(temporary), {"package_id": "p", "purl": "pkg:maven/a/b@1", "selected_paths": []})

    def test_associated_maven_modules_are_limited_to_selected_worker_context(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            selected = root / "selected"
            selected.mkdir()
            (selected / "pom.xml").write_text("<project/>")
            context = {
                "schema": "eosa.selected-module-remediation-context.v1",
                "scope": {"mode": "selected_modules_only", "selected_module_paths": ["selected"]},
                "path_enumeration": {"complete": True, "truncated": False},
                "selected_paths": [{"module_path": "selected", "nodes": [
                    {"coordinate": "org.example:selected:1.0.0"},
                    {"purl": "pkg:maven/org.example/library@1.0.0"}
                ]}],
                "associated_occurrences": [
                    {"module_path": "selected", "resolution_status": "selected"},
                ],
            }
            modules = worker._associated_maven_modules(root, context)
            self.assertEqual([item["module_path"] for item in modules], ["selected"])

    def test_incomplete_occurrence_enumeration_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / "selected"
            module.mkdir()
            (module / "pom.xml").write_text("<project/>")
            context = {
                "package_id": "p", "purl": "pkg:maven/org.example/library@1.0.0",
                "path_enumeration": {"complete": False, "truncated": True},
                "selected_paths": [{"module_path": "selected", "nodes": [{"purl": "pkg:maven/org.example/library@1.0.0"}]}],
            }
            with self.assertRaisesRegex(RuntimeError, "enumeration is incomplete"):
                worker._selected_maven_modules(root, context)

    def test_maven_snapshot_diff_detects_version_change(self):
        before = {"module": {"components": [("pkg:maven/org.example/library@1.0.0", "1.0.0")]}}
        after = {"module": {"components": [("pkg:maven/org.example/library@1.1.0", "1.1.0")]}}
        diff = worker._diff_maven_snapshots(before, after)
        self.assertEqual(len(diff["module"]["added"]), 1)
        self.assertEqual(len(diff["module"]["removed"]), 1)

    def test_patch_capture_runs_against_live_checkout_and_records_digest(self):
        import hashlib
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "EOSA test"], cwd=root, check=True)
            source = root / "pom.xml"
            source.write_text("<project><version>1.0.0</version></project>\\n")
            subprocess.run(["git", "add", "pom.xml"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "baseline"], cwd=root, check=True)
            source_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
            source.write_text("<project><version>1.1.0</version></project>\\n")
            checks = {name: {"status": "passed"} for name in (
                "advisory_eligibility", "ownership", "execution_integrity",
                "dependency_resolution", "dependency_conflicts", "build", "unit_tests"
            )}
            evidence = {}
            patch_text = worker._capture_remediation_patch(root, source_commit, checks, evidence)
            self.assertIn("1.1.0", patch_text)
            self.assertEqual(evidence["remediation_patch"]["sha256"],
                             hashlib.sha256(patch_text.encode("utf-8")).hexdigest())
            self.assertEqual(evidence["remediation_patch"]["scope"], "selected_modules_only")

    def test_patch_capture_is_skipped_when_required_gate_did_not_pass(self):
        checks = {name: {"status": "passed"} for name in (
            "advisory_eligibility", "ownership", "execution_integrity",
            "dependency_resolution", "dependency_conflicts", "build", "unit_tests"
        )}
        checks["unit_tests"]["status"] = "not_run"
        evidence = {}
        with patch.object(worker, "_run", side_effect=AssertionError("diff must not run")):
            self.assertEqual(worker._capture_remediation_patch(Path("."), "a" * 40, checks, evidence), "")
        self.assertNotIn("remediation_patch", evidence)

    def test_repository_must_be_allowlisted(self):
        with patch.dict(os.environ, {"EOSA_ALLOWED_SOURCE_REPOSITORIES": "mountaingoat-oss/nifi"}):
            self.assertEqual(worker._safe_repo("mountaingoat-oss/nifi"), "mountaingoat-oss/nifi")
            with self.assertRaises(ValueError):
                worker._safe_repo("attacker/repository")

    def test_repository_url_syntax_is_rejected(self):
        with patch.dict(os.environ, {"EOSA_ALLOWED_SOURCE_REPOSITORIES": "mountaingoat-oss/nifi"}):
            with self.assertRaises(ValueError):
                worker._safe_repo("https://github.com/mountaingoat-oss/nifi")

    def test_maven_dependency_tree_is_added_as_resolved_components(self):
        tree = "\n".join([
            "[INFO] +- org.example:library:jar:1.2.3:compile",
            "[INFO] |  +- org.example:transitive:jar:2.0.0:test",
        ])
        components = worker._maven_components_from_tree(tree)
        self.assertEqual(len(components), 2)
        self.assertEqual(components[0]["purl"], "pkg:maven/org.example/library@1.2.3")

    def test_transitive_dependency_without_local_owner_fails_closed_instead_of_override(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / "modules" / "selected"
            module.mkdir(parents=True)
            (root / "pom.xml").write_text(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>"
                "<artifactId>root</artifactId><version>1</version></project>"
            )
            (module / "pom.xml").write_text(
                "<project><modelVersion>4.0.0</modelVersion>"
                "<parent><groupId>org.example</groupId><artifactId>root</artifactId>"
                "<version>1</version><relativePath>../../pom.xml</relativePath></parent>"
                "<artifactId>selected</artifactId>"
                "<dependencyManagement><dependencies><dependency>"
                "<groupId>org.example</groupId><artifactId>platform-bom</artifactId>"
                "<version>1.0</version><type>pom</type><scope>import</scope>"
                "</dependency></dependencies></dependencyManagement></project>"
            )
            path_module = root / "modules" / "path-module"
            path_module.mkdir(parents=True)
            (path_module / "pom.xml").write_text(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>"
                "<artifactId>path-module</artifactId><properties><amqp-client.version>5.38.0</amqp-client.version></properties>"
                "<dependencyManagement><dependencies><dependency><groupId>com.rabbitmq</groupId>"
                "<artifactId>amqp-client</artifactId><version>" + "$" + "{amqp-client.version}</version>"
                "</dependency></dependencies></dependencyManagement></project>"
            )
            context = {
                "package_id": "canonical-package-id",
                "purl": "pkg:maven/com.rabbitmq/amqp-client@5.35.0",
                "selected_paths": [{"module_path": "modules/selected", "nodes": [
                    {"purl": "pkg:maven/org.example/path-module@1.0.0"},
                    {"purl": "pkg:maven/com.rabbitmq/amqp-client@5.35.0"}]}],
                "associated_occurrences": [{"module_path": "modules/selected", "resolution_status": "selected",
                    "nodes": [{"purl": "pkg:maven/com.rabbitmq/amqp-client@5.35.0", "version": "5.35.0"}]}],
                "path_enumeration": {"complete": True, "truncated": False},
            }
            package = {"namespace": "com.rabbitmq", "name": "amqp-client",
                       "purl": context["purl"], "version": "5.35.0"}
            original_pom = (module / "pom.xml").read_text()
            with patch.object(worker, "_run", return_value={"returncode": 0, "output": " M modules/selected/pom.xml"}):
                with self.assertRaisesRegex(RuntimeError, "no upstream artifact POM or imported BOM declaration"):
                    worker._update_maven(root, package, "5.39.0", context)
            self.assertEqual((module / "pom.xml").read_text(), original_pom)
            # The path-module declaration is not an editable owner of the selected
            # consumer. Incomplete upstream provenance must block edits entirely.

    def test_maven_property_update_refuses_downgrade(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pom.xml").write_text("""<project><properties><amqp-client.version>5.38.0</amqp-client.version></properties><dependencyManagement><dependencies><dependency><groupId>com.rabbitmq</groupId><artifactId>amqp-client</artifactId><version>${amqp-client.version}</version></dependency></dependencies></dependencyManagement></project>""")
            with self.assertRaisesRegex(RuntimeError, "not newer"):
                worker._update_maven(root, {"namespace": "com.rabbitmq", "name": "amqp-client", "purl": "pkg:maven/org.example/library@1.0.0"}, "5.37.0", self._dependency_context())
            self.assertIn("<amqp-client.version>5.38.0</amqp-client.version>", (root / "pom.xml").read_text())

    def test_maven_property_update_changes_only_managed_property(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pom = root / "pom.xml"
            pom.write_text("""<project><properties><amqp-client.version>5.38.0</amqp-client.version></properties><dependencyManagement><dependencies><dependency><groupId>com.rabbitmq</groupId><artifactId>amqp-client</artifactId><version>${amqp-client.version}</version></dependency></dependencies></dependencyManagement></project>""")
            with patch.object(worker, "_run", return_value={"returncode": 0, "output": " M pom.xml"}):
                update, evidence = worker._update_maven(root, {"namespace": "com.rabbitmq", "name": "amqp-client", "purl": "pkg:maven/org.example/library@1.0.0"}, "5.39.0", self._dependency_context())
            self.assertIn("<amqp-client.version>5.39.0</amqp-client.version>", pom.read_text())
            self.assertEqual(evidence["maven_declaration"]["previous_version"], "5.38.0")
            self.assertEqual(evidence["maven_declaration"]["candidate_version"], "5.39.0")

    def test_maven_property_owner_is_resolved_from_selected_module_parent_chain(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / "modules" / "selected"
            module.mkdir(parents=True)
            (root / "pom.xml").write_text("""<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId><artifactId>root</artifactId><version>1</version><properties><shared.version>1.0.0</shared.version></properties></project>""")
            module_pom = module / "pom.xml"
            module_pom.write_text("""<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.example</groupId><artifactId>root</artifactId><version>1</version><relativePath>../../pom.xml</relativePath></parent><artifactId>selected</artifactId><properties><shared.version>1.0.0</shared.version></properties><dependencyManagement><dependencies><dependency><groupId>org.example</groupId><artifactId>library</artifactId><version>${shared.version}</version></dependency></dependencies></dependencyManagement></project>""")
            context = {"package_id": "canonical-package-id", "purl": "pkg:maven/org.example/library@1.0.0",
                       "selected_paths": [{"module_path": "modules/selected", "nodes": [{"purl": "pkg:maven/org.example/library@1.0.0"}]}]}
            package = {"namespace": "org.example", "name": "library", "purl": context["purl"]}
            with patch.object(worker, "_run", return_value={"returncode": 0, "output": " M modules/selected/pom.xml"}):
                _, evidence = worker._update_maven(root, package, "1.1.0", context)
            self.assertIn("<shared.version>1.1.0</shared.version>", module_pom.read_text())
            self.assertIn("<shared.version>1.0.0</shared.version>", (root / "pom.xml").read_text())
            self.assertEqual(evidence["maven_declarations"][0]["pom"], "modules/selected/pom.xml")

    def test_empty_maven_parent_relative_path_retains_selected_module_pom(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / 'modules' / 'selected'
            module.mkdir(parents=True)
            module_pom = module / 'pom.xml'
            module_pom.write_text('''<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.external</groupId><artifactId>parent</artifactId><version>2</version><relativePath/></parent><artifactId>selected</artifactId><properties><library.version>1.0.0</library.version></properties><dependencies><dependency><groupId>org.example</groupId><artifactId>library</artifactId><version>${library.version}</version></dependency></dependencies></project>''')
            chain = worker._maven_parent_chain(root, module_pom)
            self.assertEqual(chain, [module_pom.resolve()])
            owner, value = worker._maven_property_owner(chain, 'library.version')
            self.assertEqual(owner, module_pom.resolve())
            self.assertEqual(value, '1.0.0')

    def test_empty_maven_parent_relative_path_does_not_invent_external_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / 'modules' / 'selected'
            module.mkdir(parents=True)
            module_pom = module / 'pom.xml'
            module_pom.write_text('''<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.external</groupId><artifactId>parent</artifactId><version>2</version><relativePath/></parent><artifactId>selected</artifactId><dependencies><dependency><groupId>org.example</groupId><artifactId>library</artifactId><version>${library.version}</version></dependency></dependencies></project>''')
            chain = worker._maven_parent_chain(root, module_pom)
            with self.assertRaisesRegex(RuntimeError, 'has no editable definition'):
                worker._maven_property_owner(chain, 'library.version')
    def test_maven_parent_property_owner_is_used_when_child_does_not_override(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / "modules" / "selected"
            module.mkdir(parents=True)
            (root / "pom.xml").write_text("""<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId><artifactId>root</artifactId><version>1</version><properties><library.version>1.0.0</library.version></properties><dependencyManagement><dependencies><dependency><groupId>org.example</groupId><artifactId>library</artifactId><version>${library.version}</version></dependency></dependencies></dependencyManagement></project>""")
            (module / "pom.xml").write_text("""<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.example</groupId><artifactId>root</artifactId><version>1</version><relativePath>../../pom.xml</relativePath></parent><artifactId>selected</artifactId></project>""")
            context = {"package_id": "canonical-package-id", "purl": "pkg:maven/org.example/library@1.0.0",
                       "selected_paths": [{"module_path": "modules/selected", "nodes": [{"purl": "pkg:maven/org.example/library@1.0.0"}]}]}
            package = {"namespace": "org.example", "name": "library", "purl": context["purl"]}
            with patch.object(worker, "_run", return_value={"returncode": 0, "output": " M pom.xml"}):
                _, evidence = worker._update_maven(root, package, "1.1.0", context)
            self.assertIn("<library.version>1.1.0</library.version>", (root / "pom.xml").read_text())
            self.assertEqual(evidence["maven_declarations"][0]["pom"], "pom.xml")
    def test_maven_transitive_dependency_without_declaration_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / "modules" / "selected"
            module.mkdir(parents=True)
            pom = module / "pom.xml"
            original = "<project><modelVersion>4.0.0</modelVersion><artifactId>selected</artifactId></project>"
            pom.write_text(original)
            context = {"package_id": "canonical-package-id", "purl": "pkg:maven/com.rabbitmq/amqp-client@5.35.0",
                       "selected_paths": [{"module_path": "modules/selected", "nodes": [
                           {"purl": "pkg:maven/org.example/root@1.0.0"},
                           {"purl": "pkg:maven/com.rabbitmq/amqp-client@5.35.0"}]}],
                       "path_enumeration": {"complete": True, "truncated": False}}
            package = {"namespace": "com.rabbitmq", "name": "amqp-client", "purl": context["purl"]}
            def fake_run(command, cwd, timeout=180, output_limit=30000):
                if "help:evaluate" in command:
                    return {"returncode": 0, "output": str(root / ".m2" / "repository")}
                # Simulate an upstream POM that cannot be found in the local
                # repository after a successful fetch attempt.
                return {"returncode": 0, "output": ""}
            with patch.object(worker, "_run", side_effect=fake_run):
                with self.assertRaisesRegex(RuntimeError, "ownership is inconclusive"):
                    worker._update_maven(root, package, "5.39.0", context)
            self.assertEqual(pom.read_text(), original)

    def test_maven_transitive_dependency_without_owner_is_rejected_before_version_check(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / "selected"
            module.mkdir()
            (module / "pom.xml").write_text("<project/>")
            context = {
                "package_id": "canonical-package-id",
                "purl": "pkg:maven/com.rabbitmq/amqp-client@5.35.0",
                "selected_paths": [{"module_path": "selected", "nodes": [
                    {"purl": "pkg:maven/com.rabbitmq/amqp-client@5.35.0"}]}],
            }
            package = {"namespace": "com.rabbitmq", "name": "amqp-client", "purl": context["purl"]}
            def fake_run(command, cwd, timeout=180, output_limit=30000):
                if "help:evaluate" in command:
                    return {"returncode": 0, "output": str(root / ".m2" / "repository")}
                return {"returncode": 0, "output": ""}
            with patch.object(worker, "_run", side_effect=fake_run):
                with self.assertRaisesRegex(RuntimeError, "ownership is inconclusive"):
                    worker._update_maven(root, package, "5.35.0", context)

    def test_candidate_version_rejects_argument_like_values(self):
        with self.assertRaises(ValueError):
            worker._validated_version("--exec=unsafe")

    def test_selected_module_sbom_excludes_associated_omitted_module(self):
        selected = {"module_path": "selected"}
        graph = {
            "selected": {"components": [
                ("pkg:maven/org.example/core@1.0.0", "1.0.0"),
                ("pkg:maven/org.example/transitive@2.0.0", "2.0.0"),
            ]},
            "associated-omitted": {"components": [
                ("pkg:maven/org.example/core@1.0.0", "1.0.0"),
                ("pkg:maven/org.example/omitted-only@3.0.0", "3.0.0"),
            ]},
        }
        components = worker._selected_module_sbom_components(graph, [selected])
        purls = {item["purl"] for item in components}
        self.assertEqual(purls, {
            "pkg:maven/org.example/core@1.0.0",
            "pkg:maven/org.example/transitive@2.0.0",
        })
        self.assertTrue(all(
            prop["value"] == "selected"
            for item in components for prop in item["properties"]
        ))

    def test_selected_module_sbom_deduplicates_components_and_retains_module_associations(self):
        graph = {
            "selected-a": {"components": [("pkg:maven/org.example/shared@1.0.0", "1.0.0")]},
            "selected-b": {"components": [("pkg:maven/org.example/shared@1.0.0", "1.0.0")]},
        }
        components = worker._selected_module_sbom_components(
            graph, [{"module_path": "selected-a"}, {"module_path": "selected-b"}]
        )
        self.assertEqual(len(components), 1)
        self.assertEqual(
            {item["value"] for item in components[0]["properties"]},
            {"selected-a", "selected-b"},
        )

    def test_scoped_sbom_does_not_run_repository_wide_syft_scan(self):
        import json
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "candidate.cdx.json"
            components = [{
                "type": "library", "name": "demo", "version": "1.0.0",
                "purl": "pkg:maven/org.example/demo@1.0.0",
                "bom-ref": "pkg:maven/org.example/demo@1.0.0",
                "properties": [{"name": "eosa:module-path", "value": "selected"}],
            }]
            with patch.object(worker, "_run", side_effect=AssertionError("Syft must not run for a scoped Maven SBOM")):
                sbom, metadata = worker._fresh_sbom(Path(temporary), output, extra_components=components)
            self.assertEqual(metadata["scope"], "selected_remediation_modules")
            self.assertEqual(len(json.loads(output.read_text())["components"]), 1)
            self.assertEqual(sbom["components"][0]["properties"][0]["value"], "selected")

    def test_npm_transitive_candidate_without_direct_owner_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "package.json").write_text('{"name":"sample","version":"1.0.0"}')
            with self.assertRaisesRegex(RuntimeError, "ownership is unproven"):
                worker._update_npm(root, {"name": "left-pad"}, "1.3.0")
            import json
            manifest = json.loads((root / "package.json").read_text())
            self.assertNotIn("overrides", manifest)


    def test_worker_bounds_each_evidence_entry_to_api_contract(self):
        checks = {
            name: worker._check("passed", "ok", ["x" * 12000])
            for name in ("advisory_eligibility", "ownership", "execution_integrity",
                         "dependency_resolution", "dependency_conflicts", "build",
                         "unit_tests", "security_reassessment")
        }
        self.assertTrue(all(len(item["evidence"][0]) == 2000 for item in checks.values()))
        result = evaluate_compatibility(
            checks, source_commit="a" * 40, candidate_version="5.39.0")
        self.assertEqual(result["checks"]["dependency_resolution"]["status"], "passed")

    def test_api_submission_error_includes_response_body(self):
        from io import BytesIO
        from urllib.error import HTTPError
        error = HTTPError("https://eosa.invalid/results", 422, "Unprocessable Entity",
                          {}, BytesIO(b'{"detail":"dependency_resolution.evidence must be an array"}'))
        with patch.object(worker, "urlopen", side_effect=error):
            with self.assertRaisesRegex(RuntimeError, "dependency_resolution.evidence"):
                worker._api_submit("https://eosa.invalid", "job-id", "token", {})


    def test_main_preserves_passed_gate_when_later_gate_is_inconclusive(self):
        import json
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            job_file = root / "job.json"
            result_file = root / "result.json"
            job_file.write_text(json.dumps({"candidate_version": "5.39.0", "source_commit": "a" * 40}))
            def stop_at_ownership(job, state):
                state["checks"]["advisory_eligibility"] = worker._check(
                    "passed", "Both bound advisories affect installed version; candidate is safe.")
                state["evidence"]["gate_1_advisory"] = {"status": "passed", "advisories": ["GHSA-one", "GHSA-two"]}
                raise worker.GateExecutionError("ownership", "inconclusive", "No editable owner proven.")
            with patch.dict(os.environ, {
                "EOSA_JOB_DOCUMENT_FILE": str(job_file),
                "EOSA_RESULT_FILE": str(result_file),
            }, clear=False), patch.object(worker, "execute", side_effect=stop_at_ownership):
                self.assertEqual(worker.main(), 0)
            result = json.loads(result_file.read_text())
            self.assertEqual(result["checks"]["advisory_eligibility"]["status"], "passed")
            self.assertEqual(result["checks"]["ownership"]["status"], "inconclusive")
            self.assertEqual(result["checks"]["execution_integrity"]["status"], "not_run")
            self.assertEqual(result["evidence"]["gate_1_advisory"]["advisories"], ["GHSA-one", "GHSA-two"])
            self.assertEqual(result["evidence"]["stopped_at_gate"], "ownership")



    def test_selected_occurrence_baseline_matches_versionless_purl(self):
        occurrences = [{
            "module_path": "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors",
            "resolution_status": "selected",
            "nodes": [{
                "purl": "pkg:maven/com.rabbitmq/amqp-client",
                "version": "5.35.0",
            }],
        }]
        versions = worker._assessment_occurrence_versions(
            occurrences,
            "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors",
            "pkg:maven/com.rabbitmq/amqp-client@5.35.0",
        )
        self.assertEqual(versions, {"5.35.0"})

    def test_selected_occurrence_baseline_reads_maven_coordinate_when_purl_and_version_are_null(self):
        occurrences = [{
            "module_path": "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors",
            "resolution_status": "selected",
            "occurrence_index": 260,
            "nodes": [
                {"purl": None, "version": None,
                 "coordinate": "org.apache.nifi:nifi-graph-processors:pom:2.14.0-SNAPSHOT"},
                {"purl": None, "version": None,
                 "coordinate": "org.apache.nifi:nifi-graph-test-clients:jar:2.14.0-SNAPSHOT:compile"},
                {"purl": None, "version": None,
                 "coordinate": "org.janusgraph:janusgraph-core:jar:1.3.0-20261028-235300.a59ae8d:compile"},
                {"purl": None, "version": None,
                 "coordinate": "io.dropwizard.metrics:metrics-graphite:jar:4.2.40:compile"},
                {"purl": None, "version": None,
                 "coordinate": "com.rabbitmq:amqp-client:jar:5.35.0:compile"},
            ],
        }]
        versions = worker._assessment_occurrence_versions(
            occurrences,
            "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors",
            "pkg:maven/com.rabbitmq/amqp-client@5.35.0",
            "com.rabbitmq", "amqp-client",
        )
        self.assertEqual(versions, {"5.35.0"})

    def test_matching_versionless_purl_uses_maven_coordinate_version(self):
        module = "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors"
        occurrences = [{
            "module_path": module,
            "resolution_status": "selected",
            "occurrence_index": 260,
            "nodes": [{
                "purl": "pkg:maven/com.rabbitmq/amqp-client",
                "version": None,
                "coordinate": "com.rabbitmq:amqp-client:jar:5.35.0:test",
            }],
        }]
        versions = worker._assessment_occurrence_versions(
            occurrences, module, "pkg:maven/com.rabbitmq/amqp-client@5.35.0",
            "com.rabbitmq", "amqp-client",
        )
        self.assertEqual(versions, {"5.35.0"})

    def test_matching_purl_rejects_conflicting_maven_coordinate_identity(self):
        module = "selected"
        occurrences = [{
            "module_path": module,
            "nodes": [{
                "purl": "pkg:maven/com.rabbitmq/amqp-client",
                "version": None,
                "coordinate": "org.example:other-library:jar:5.35.0:test",
            }],
        }]
        with self.assertRaisesRegex(RuntimeError, "conflicting PURL and Maven coordinate identity"):
            worker._assessment_occurrence_versions(
                occurrences, module, "pkg:maven/com.rabbitmq/amqp-client@5.35.0",
                "com.rabbitmq", "amqp-client",
            )

    def test_selected_occurrence_baseline_matches_versioned_purl(self):
        occurrences = [{
            "module_path": "selected",
            "resolution_status": "selected",
            "nodes": [{
                "purl": "pkg:maven/com.rabbitmq/amqp-client@5.35.0",
                "version": "5.35.0",
            }],
        }]
        self.assertEqual(
            worker._assessment_occurrence_versions(
                occurrences, "selected", "pkg:maven/com.rabbitmq/amqp-client@5.35.0"
            ),
            {"5.35.0"},
        )

    def test_assessment_graph_baseline_replaces_original_maven_resolution(self):
        context = {
            "baseline_graphs": {
                "selected": {"components": [["pkg:maven/com.rabbitmq/amqp-client@5.35.0", "5.35.0"],
                                             ["pkg:maven/org.example/core@1.0.0", "1.0.0"]],
                             "unmapped_dependency_count": 0, "source_commit": "a" * 40},
                "omitted": {"components": [["pkg:maven/com.rabbitmq/amqp-client@5.35.0", "5.35.0"]],
                            "unmapped_dependency_count": 0, "source_commit": "a" * 40},
            }
        }
        modules = [{"module_path": "selected"}, {"module_path": "omitted"}]
        baseline = worker._maven_assessment_baseline(context, modules, "a" * 40)
        self.assertEqual(baseline["selected"]["components"][0][1], "5.35.0")
        self.assertEqual(baseline["omitted"]["components"][0][1], "5.35.0")

    def test_assessment_graph_baseline_rejects_missing_or_unmapped_snapshot(self):
        modules = [{"module_path": "selected"}]
        with self.assertRaisesRegex(RuntimeError, "missing"):
            worker._maven_assessment_baseline({}, modules, "a" * 40)
        with self.assertRaisesRegex(RuntimeError, "unmapped"):
            worker._maven_assessment_baseline({
                "baseline_graphs": {"selected": {"components": [["pkg:maven/a/b@1", "1"]],
                                                   "unmapped_dependency_count": 2,
                                                   "source_commit": "a" * 40}}
            }, modules, "a" * 40)

    def test_candidate_graph_changes_only_selected_occurrence_and_preserves_omitted(self):
        purl = "pkg:maven/com.rabbitmq/amqp-client"
        context = {
            "associated_occurrences": [
                {"module_path": "selected", "resolution_status": "selected",
                 "occurrence_index": 1, "nodes": [{"purl": purl + "@5.35.0", "version": "5.35.0"}]},
            ]
        }
        original = {"selected": {"components": [(purl + "@5.35.0", "5.35.0")]}}
        updated = {"selected": {"components": [(purl + "@5.39.0", "5.39.0")]}}
        diff = worker._diff_maven_snapshots(original, updated)
        result = worker._verify_maven_occurrence_targets(
            {"purl": purl + "@5.35.0"}, "5.39.0", context, original, updated, diff,
            [{"module_path": "selected"}], [{"module_path": "selected"}],
        )
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["worker_scope"], "selected_modules_only")
        self.assertEqual(result["occurrence_results"]["selected"]["candidate_resolved_versions"], ["5.39.0"])

    def test_selected_only_verification_reads_coordinate_backed_occurrence(self):
        purl = "pkg:maven/com.rabbitmq/amqp-client"
        module = "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors"
        context = {"associated_occurrences": [{
            "module_path": module, "resolution_status": "selected", "occurrence_index": 260,
            "nodes": [{"purl": None, "version": None,
                       "coordinate": "com.rabbitmq:amqp-client:jar:5.35.0:compile"}],
        }]}
        original = {module: {"components": [(purl + "@5.35.0", "5.35.0")]}}
        candidate = {module: {"components": [(purl + "@5.39.0", "5.39.0")]}}
        diff = worker._diff_maven_snapshots(original, candidate)
        result = worker._verify_maven_occurrence_targets(
            {"purl": purl + "@5.35.0", "namespace": "com.rabbitmq", "name": "amqp-client"},
            "5.39.0", context, original, candidate, diff,
            [{"module_path": module}], [{"module_path": module}],
        )
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["worker_scope"], "selected_modules_only")

    def test_candidate_graph_rejects_pre_edit_maven_baseline_mismatch(self):
        purl = "pkg:maven/com.rabbitmq/amqp-client"
        context = {"associated_occurrences": [{
            "module_path": "selected", "resolution_status": "selected",
            "nodes": [{"purl": purl + "@5.35.0", "version": "5.35.0"}],
        }]}
        original = {"selected": {"components": [(purl + "@5.34.0", "5.34.0")]}}
        candidate = {"selected": {"components": [(purl + "@5.39.0", "5.39.0")]}}
        diff = worker._diff_maven_snapshots(original, candidate)
        with self.assertRaisesRegex(RuntimeError, "Pre-edit Maven effective graph does not match"):
            worker._verify_maven_occurrence_targets(
                {"purl": purl + "@5.35.0", "namespace": "com.rabbitmq", "name": "amqp-client"},
                "5.39.0", context, original, candidate, diff,
                [{"module_path": "selected"}], [{"module_path": "selected"}],
            )

    def test_candidate_graph_compares_effective_maven_baseline_not_inventory_conflict_losers(self):
        purl = "pkg:maven/com.rabbitmq/amqp-client"
        module = "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors"
        context = {"associated_occurrences": [{
            "module_path": module, "resolution_status": "selected", "occurrence_index": 260,
            "nodes": [{"purl": purl + "@5.35.0", "version": "5.35.0"}],
        }]}
        # The assessment inventory retains conflict-loser versions alongside the
        # effective versions. They are deliberately not used as the Maven tree diff
        # baseline because dependency:tree reports effective reactor resolution.
        assessment_inventory = {
            module: {"components": [
                ("pkg:maven/com.carrotsearch/hppc@0.7.1", "0.7.1"),
                ("pkg:maven/com.carrotsearch/hppc@0.10.0", "0.10.0"),
                ("pkg:maven/org.antlr/antlr4-runtime@4.9.1", "4.9.1"),
                ("pkg:maven/org.antlr/antlr4-runtime@4.13.2", "4.13.2"),
                ("pkg:maven/org.jspecify/jspecify@1.0.1", "1.0.1"),
                ("pkg:maven/org.jspecify/jspecify@1.0.0", "1.0.0"),
                (purl + "@5.35.0", "5.35.0"),
            ]}
        }
        # Before/after snapshots are generated by the same Maven reactor
        # dependency:tree command. Only the target version is expected to differ.
        original_effective = {module: {"components": [
            ("pkg:maven/com.carrotsearch/hppc@0.10.0", "0.10.0"),
            ("pkg:maven/org.antlr/antlr4-runtime@4.13.2", "4.13.2"),
            ("pkg:maven/org.jspecify/jspecify@1.0.0", "1.0.0"),
            (purl + "@5.35.0", "5.35.0"),
        ]}}
        candidate_effective = {module: {"components": [
            ("pkg:maven/com.carrotsearch/hppc@0.10.0", "0.10.0"),
            ("pkg:maven/org.antlr/antlr4-runtime@4.13.2", "4.13.2"),
            ("pkg:maven/org.jspecify/jspecify@1.0.0", "1.0.0"),
            (purl + "@5.39.0", "5.39.0"),
        ]}}
        diff = worker._diff_maven_snapshots(original_effective, candidate_effective)
        result = worker._verify_maven_occurrence_targets(
            {"purl": purl + "@5.35.0", "namespace": "com.rabbitmq", "name": "amqp-client"},
            "5.39.0", context, original_effective, candidate_effective, diff,
            [{"module_path": module}], [{"module_path": module}],
        )
        self.assertEqual(result["status"], "passed")
        self.assertEqual(len(assessment_inventory[module]["components"]), 7)
        self.assertEqual(diff[module]["removed"], [{
            "purl": purl + "@5.35.0", "version": "5.35.0"
        }])
        self.assertEqual(diff[module]["added"], [{
            "purl": purl + "@5.39.0", "version": "5.39.0"
        }])

    def test_candidate_graph_rejects_unrelated_dependency_change(self):
        purl = "pkg:maven/com.rabbitmq/amqp-client"
        context = {"associated_occurrences": [
            {"module_path": "selected", "resolution_status": "selected",
             "nodes": [{"purl": purl + "@5.35.0", "version": "5.35.0"}]}
        ]}
        original = {"selected": {"components": [(purl + "@5.35.0", "5.35.0")]}}
        updated = {"selected": {"components": [(purl + "@5.39.0", "5.39.0"),
                                                ("pkg:maven/org.example/unexpected@2.0.0", "2.0.0")]}}
        diff = worker._diff_maven_snapshots(original, updated)
        with self.assertRaisesRegex(RuntimeError, "unrelated dependency changes"):
            worker._verify_maven_occurrence_targets(
                {"purl": purl + "@5.35.0"}, "5.39.0", context, original, updated, diff,
                [{"module_path": "selected"}], [{"module_path": "selected"}],
            )


if __name__ == "__main__":
    unittest.main()


class MavenProvenanceTests(unittest.TestCase):
    def test_resolves_project_version_for_imported_bom(self):
        from scripts.remediation.maven_provenance import inspect_dependency_provenance
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            owner = repository / "io" / "dropwizard" / "metrics" / "metrics-graphite" / "4.2.40" / "metrics-graphite-4.2.40.pom"
            owner.parent.mkdir(parents=True)
            owner.write_text(
                "<project><modelVersion>4.0.0</modelVersion><groupId>io.dropwizard.metrics</groupId>"
                "<artifactId>metrics-graphite</artifactId><version>4.2.40</version>"
                "<dependencyManagement><dependencies><dependency><groupId>io.dropwizard.metrics</groupId>"
                "<artifactId>metrics-bom</artifactId><version>${project.version}</version>"
                "<type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>"
                "<properties><rabbitmq.version>5.35.0</rabbitmq.version></properties>"
                "<dependencies><dependency><groupId>com.rabbitmq</groupId>"
                "<artifactId>amqp-client</artifactId><version>${rabbitmq.version}</version>"
                "</dependency></dependencies></project>"
            )
            bom = repository / "io" / "dropwizard" / "metrics" / "metrics-bom" / "4.2.40" / "metrics-bom-4.2.40.pom"
            calls = []
            def fetch(group, artifact, version):
                calls.append((group, artifact, version))
                bom.parent.mkdir(parents=True, exist_ok=True)
                bom.write_text(
                    "<project><modelVersion>4.0.0</modelVersion><groupId>io.dropwizard.metrics</groupId>"
                    "<artifactId>metrics-bom</artifactId><version>4.2.40</version></project>"
                )
                return {"returncode": 0, "output": ""}
            result = inspect_dependency_provenance(
                repository, "io.dropwizard.metrics", "metrics-graphite", "4.2.40",
                "com.rabbitmq", "amqp-client", fetch_pom=fetch
            )
            self.assertEqual(calls, [("io.dropwizard.metrics", "metrics-bom", "4.2.40")])
            self.assertTrue(result["complete"])
            declaration = next(item for item in result["declarations"] if item["owner_role"] == "dependency_path_artifact")
            self.assertEqual(declaration["version_expression"], "${rabbitmq.version}")
            self.assertEqual(declaration["resolved_version_expression"], "5.35.0")
            self.assertEqual(result["imported_boms"][0]["artifact_id"], "metrics-bom")
            self.assertEqual(result["imported_boms"][0]["resolved_version"], "4.2.40")


    def test_maven_path_node_coordinate_uses_coordinate_when_purl_missing(self):
        from scripts.remediation.worker import _maven_path_node_coordinate
        self.assertEqual(
            _maven_path_node_coordinate({
                "purl": None,
                "coordinate": "io.dropwizard.metrics:metrics-graphite:jar:4.2.40:test",
            }),
            ("io.dropwizard.metrics", "metrics-graphite", "4.2.40"),
        )

    def test_maven_path_node_coordinate_supports_purl_fallback(self):
        from scripts.remediation.worker import _maven_path_node_coordinate
        self.assertEqual(
            _maven_path_node_coordinate({
                "purl": "pkg:maven/io.dropwizard.metrics/metrics-graphite@4.2.40",
                "coordinate": None,
            }),
            ("io.dropwizard.metrics", "metrics-graphite", "4.2.40"),
        )

    def test_inspects_external_artifact_pom_and_imported_bom(self):
        from scripts.remediation.maven_provenance import inspect_dependency_provenance
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            bom = repository / "org" / "example" / "platform-bom" / "1.0" / "platform-bom-1.0.pom"
            bom.parent.mkdir(parents=True)
            bom.write_text(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>"
                "<artifactId>platform-bom</artifactId><version>1.0</version>"
                "<dependencyManagement><dependencies><dependency><groupId>com.rabbitmq</groupId>"
                "<artifactId>amqp-client</artifactId><version>5.36.1</version></dependency>"
                "</dependencies></dependencyManagement></project>"
            )
            upstream = repository / "org" / "example" / "metrics-graphite" / "2.0" / "metrics-graphite-2.0.pom"
            upstream.parent.mkdir(parents=True)
            upstream.write_text(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>"
                "<artifactId>metrics-graphite</artifactId><version>2.0</version>"
                "<dependencyManagement><dependencies><dependency><groupId>org.example</groupId>"
                "<artifactId>platform-bom</artifactId><version>1.0</version><type>pom</type>"
                "<scope>import</scope></dependency></dependencies></dependencyManagement>"
                "<dependencies><dependency><groupId>com.rabbitmq</groupId>"
                "<artifactId>amqp-client</artifactId></dependency></dependencies></project>"
            )
            evidence = inspect_dependency_provenance(repository, "org.example", "metrics-graphite", "2.0", "com.rabbitmq", "amqp-client")
            self.assertTrue(evidence["complete"])
            self.assertEqual(len(evidence["declarations"]), 2)
            self.assertEqual(next(item for item in evidence["declarations"] if item["owner_role"] == "imported_bom")["version_expression"], "5.36.1")
            self.assertEqual(evidence["declarations"][0]["version_expression"], "5.36.1")
    def test_fetches_missing_parent_pom_on_demand(self):
        from scripts.remediation.maven_provenance import inspect_dependency_provenance
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            artifact = repository / "org" / "example" / "metrics-graphite" / "2.0" / "metrics-graphite-2.0.pom"
            artifact.parent.mkdir(parents=True)
            artifact.write_text(
                "<project><modelVersion>4.0.0</modelVersion><parent>"
                "<groupId>org.example</groupId><artifactId>shared-parent</artifactId>"
                "<version>1.0</version></parent><artifactId>metrics-graphite</artifactId></project>"
            )
            calls = []
            def fetch(group, artifact_id, version):
                calls.append((group, artifact_id, version))
                parent = repository / "org" / "example" / "shared-parent" / "1.0" / "shared-parent-1.0.pom"
                parent.parent.mkdir(parents=True)
                parent.write_text(
                    "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>"
                    "<artifactId>shared-parent</artifactId><version>1.0</version>"
                    "<dependencyManagement><dependencies><dependency><groupId>com.rabbitmq</groupId>"
                    "<artifactId>amqp-client</artifactId><version>5.36.1</version></dependency>"
                    "</dependencies></dependencyManagement></project>"
                )
                return {"returncode": 0, "output": ""}
            evidence = inspect_dependency_provenance(
                repository, "org.example", "metrics-graphite", "2.0",
                "com.rabbitmq", "amqp-client", fetch_pom=fetch
            )
            self.assertEqual(calls, [("org.example", "shared-parent", "1.0")])
            self.assertTrue(evidence["complete"])
            self.assertEqual(evidence["declarations"][0]["version_expression"], "5.36.1")



class MavenTreeParsingRegressionTests(unittest.TestCase):
    def test_parses_candidate_from_verbose_maven_dependency_tree(self):
        output = """[INFO] org.example:consumer:jar:1.0.0
[INFO] \\+- io.dropwizard.metrics:metrics-graphite:jar:4.2.40:test
[INFO] |  \\+- com.rabbitmq:amqp-client:jar:5.39.0:test
"""
        components = worker._maven_components_from_tree(output)
        by_name = {item["name"]: item["version"] for item in components}
        self.assertEqual(by_name["metrics-graphite"], "4.2.40")
        self.assertEqual(by_name["amqp-client"], "5.39.0")

    def test_candidate_verification_rejects_empty_observation(self):
        purl = "pkg:maven/com.rabbitmq/amqp-client"
        module = "selected"
        context = {"associated_occurrences": [{
            "module_path": module, "resolution_status": "selected",
            "nodes": [{"purl": purl + "@5.35.0", "version": "5.35.0"}],
        }]}
        original = {module: {"components": [(purl + "@5.35.0", "5.35.0")]}}
        candidate = {module: {"components": []}}
        diff = worker._diff_maven_snapshots(original, candidate)
        with self.assertRaisesRegex(RuntimeError, "observed=\\[\\]"):
            worker._verify_maven_occurrence_targets(
                {"purl": purl + "@5.35.0", "namespace": "com.rabbitmq", "name": "amqp-client"},
                "5.39.0", context, original, candidate, diff,
                [{"module_path": module}], [{"module_path": module}],
            )


class SelectedConsumerMavenOwnerFilterTests(unittest.TestCase):
    def test_non_controlling_collateral_declaration_cannot_prove_selected_owner(self):
        traces = [{
            "coordinate": "org.apache.nifi:nifi-graph-test-clients:2.14.0-SNAPSHOT",
            "upstream_pom_provenance": {
                "declarations": [{
                    "property_reference": "amqp-client.version",
                    "version_expression": "${amqp-client.version}",
                    "resolved_version_expression": "5.38.0",
                    "controls_selected_consumer": False,
                }]
            }
        }]
        declarations = [
            declaration for trace in traces
            for declaration in (trace.get("upstream_pom_provenance") or {}).get("declarations", [])
            if declaration.get("controls_selected_consumer") is not False
        ]
        self.assertEqual(declarations, [])
        # The original trace is retained for collateral reporting.
        self.assertEqual(len(traces[0]["upstream_pom_provenance"]["declarations"]), 1)

    def test_unresolved_non_controlling_property_is_collateral_not_owner_blocker(self):
        traces = [{
            "coordinate": "org.apache.nifi:nifi-graph-test-clients:2.14.0-SNAPSHOT",
            "upstream_pom_provenance": {
                "declarations": [{
                    "property_reference": "amqp-client.version",
                    "version_expression": "${amqp-client.version}",
                    "resolved_version_expression": "",
                    "controls_selected_consumer": False,
                }]
            }
        }]
        self.assertEqual(worker._unresolved_selected_owner_properties(traces), [])

    def test_unresolved_selected_owner_property_blocks_gate(self):
        traces = [{
            "coordinate": "io.dropwizard.metrics:metrics-graphite:4.2.40",
            "upstream_pom_provenance": {
                "declarations": [{
                    "property_reference": "rabbitmq.version",
                    "version_expression": "${rabbitmq.version}",
                    "resolved_version_expression": "",
                }]
            }
        }]
        unresolved = worker._unresolved_selected_owner_properties(traces)
        self.assertEqual(len(unresolved), 1)
        self.assertEqual(unresolved[0]["declaration"]["property_reference"], "rabbitmq.version")


class MavenFailureEvidenceTests(unittest.TestCase):
    def test_failure_excerpt_keeps_actionable_maven_error_lines(self):
        output = """[INFO] Scanning for projects...
[INFO] Building selected 1.0
[ERROR] Failed to execute goal org.apache.maven.plugins:maven-compiler-plugin:3.13.0:compile
[ERROR] /workspace/src/Main.java:[42,9] cannot find symbol
[INFO] BUILD FAILURE
[INFO] Total time:  12.345 s
"""
        excerpt = worker._maven_failure_excerpt(output)
        self.assertIn("Failed to execute goal", excerpt)
        self.assertIn("cannot find symbol", excerpt)
        self.assertIn("BUILD FAILURE", excerpt)
        self.assertNotIn("Scanning for projects", excerpt)

    def test_failure_excerpt_is_bounded_and_falls_back_when_no_error_marker_exists(self):
        excerpt = worker._maven_failure_excerpt("x" * 5000, limit=120)
        self.assertEqual(len(excerpt), 120)
        self.assertEqual(excerpt, "x" * 120)


class MavenBuildScopeTests(unittest.TestCase):
    def test_build_and_test_commands_use_root_reactor_selected_module_and_am(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pom.xml").write_text("<project/>")
            module = {
                "module_path": "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors",
                "pom": str(root / "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors/pom.xml"),
            }
            build = worker._maven_reactor_command(root, module, ["-DskipTests", "package"])
            tests = worker._maven_reactor_command(root, module, ["test"], also_make=False)
        build_prefix = [
            "mvn", "-B", "-ntp", "-f", str(root / "pom.xml"),
            "-pl", module["module_path"], "-am",
        ]
        test_prefix = [
            "mvn", "-B", "-ntp", "-f", str(root / "pom.xml"),
            "-pl", module["module_path"],
        ]
        self.assertEqual(build[:len(build_prefix)], build_prefix)
        self.assertEqual(build[len(build_prefix):], ["-DskipTests", "package"])
        self.assertEqual(tests[:len(test_prefix)], test_prefix)
        self.assertEqual(tests[len(test_prefix):], ["test"])

    def test_reactor_build_refuses_missing_root_pom(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError, "root pom.xml is missing"):
                worker._maven_reactor_command(Path(temporary), {"module_path": "selected"}, ["package"])


    def test_build_and_tests_execute_only_selected_remediation_modules(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pom.xml").write_text("<project/>")
            for module_path in ("selected", "associated-omitted"):
                module_dir = root / module_path
                module_dir.mkdir()
                (module_dir / "pom.xml").write_text("<project/>")

            def fake_run(command, cwd, timeout=1800, output_limit=30000):
                if command[-1] == "test":
                    report_dir = root / "selected" / "target" / "surefire-reports"
                    report_dir.mkdir(parents=True)
                    (report_dir / "TEST-selected.xml").write_text(
                        '<testsuite tests="2" failures="0" errors="0" skipped="0"/>'
                    )
                return {"returncode": 0, "output": "BUILD SUCCESS"}

            selected = [{"module_path": "selected", "pom": str(root / "selected" / "pom.xml")}]
            with patch.object(worker, "_run", side_effect=fake_run) as run:
                builds, tests, build_check, test_check = worker._maven_build_and_test_selected_modules(root, selected)

            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(len(builds), 1)
            self.assertEqual(len(tests), 1)
            self.assertTrue(all(command[command.index("-pl") + 1] == "selected" for command in commands))
            self.assertIn("-am", commands[0])
            self.assertNotIn("-am", commands[1])
            self.assertEqual(commands[0][-1], "install")
            self.assertEqual(commands[1][-1], "test")
            self.assertEqual(build_check["status"], "passed")
            self.assertEqual(test_check["status"], "passed")
            self.assertEqual(tests[0]["totals"]["tests"], 2)

    def test_unit_tests_are_not_started_when_selected_module_build_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pom.xml").write_text("<project/>")
            module_dir = root / "selected"
            module_dir.mkdir()
            (module_dir / "pom.xml").write_text("<project/>")
            with patch.object(worker, "_run", return_value={"returncode": 1, "output": "BUILD FAILURE"}) as run:
                builds, tests, build_check, test_check = worker._maven_build_and_test_selected_modules(
                    root, [{"module_path": "selected", "pom": str(module_dir / "pom.xml")}]
                )
            self.assertEqual(run.call_count, 1)
            self.assertEqual(build_check["status"], "failed")
            self.assertEqual(test_check["status"], "not_run")
            self.assertEqual(tests[0]["status"], "not_run")


class MavenReactorOutputRetentionTests(unittest.TestCase):
    def test_run_can_preserve_complete_reactor_log_for_parser(self):
        import sys
        prefix = "PROJECT_MARKER_" + ("x" * 32000) + "\\n"
        script = "import sys; sys.stdout.write(" + repr(prefix) + "); sys.stdout.write('END_MARKER\\n')"
        result = worker._run([sys.executable, "-c", script], Path.cwd(), 30, output_limit=None)
        self.assertEqual(result["returncode"], 0)
        self.assertTrue(result["output"].startswith("PROJECT_MARKER_"))
        self.assertIn("END_MARKER", result["output"])

    def test_run_keeps_default_bounded_tail_for_other_commands(self):
        import sys
        script = "import sys; sys.stdout.write('A' * 40000); sys.stdout.write('END_MARKER')"
        result = worker._run([sys.executable, "-c", script], Path.cwd(), 30)
        self.assertEqual(len(result["output"]), 30000)
        self.assertTrue(result["output"].endswith("END_MARKER"))


class MavenReactorTreeTests(unittest.TestCase):
    def test_reactor_tree_section_supports_dependency_plugin_execution_markers(self):
        output = """[INFO] --- maven-dependency-plugin:3.8.1:tree (default-cli) @ nifi-graph-test-clients ---
[INFO] org.apache.nifi:nifi-graph-test-clients:jar:2.14.0-SNAPSHOT
[INFO] \\+- org.janusgraph:janusgraph-core:jar:1.3.0:test
[INFO] \\ - (com.rabbitmq:amqp-client:jar:5.38.0:test - omitted for conflict)
[INFO] --- maven-dependency-plugin:3.8.1:tree (default-cli) @ nifi-graph-processors ---
[INFO] org.apache.nifi:nifi-graph-processors:jar:2.14.0-SNAPSHOT
[INFO] \\+- org.apache.nifi:nifi-graph-test-clients:jar:2.14.0-SNAPSHOT:test
[INFO] |  \\+- org.janusgraph:janusgraph-core:jar:1.3.0:test
[INFO] |  |  \\+- io.dropwizard.metrics:metrics-graphite:jar:4.2.40:test
[INFO] |  |  |  \\+- com.rabbitmq:amqp-client:jar:5.39.0:test
"""
        section, header = worker._maven_project_tree_section(
            output, "org.apache.nifi:nifi-graph-processors:2.14.0-SNAPSHOT"
        )
        self.assertEqual(header, "org.apache.nifi:nifi-graph-processors")
        components = worker._maven_components_from_tree(section)
        versions = {item["name"]: item["version"] for item in components}
        self.assertEqual(versions["amqp-client"], "5.39.0")
        self.assertEqual(versions["nifi-graph-test-clients"], "2.14.0-SNAPSHOT")


    def test_reactor_tree_section_selects_only_the_selected_project(self):
        output = """[INFO] ----------------< org.example:dependency-module >----------------
[INFO] Building dependency-module 1.0
[INFO] --- maven-dependency-plugin:3.8.1:tree (default-cli) @ dependency-module ---
[INFO] org.example:dependency-module:jar:1.0
[INFO] \\+- com.rabbitmq:amqp-client:jar:5.38.0:test
[INFO] ----------------< org.example:selected >----------------
[INFO] Building selected 1.0
[INFO] --- maven-dependency-plugin:3.8.1:tree (default-cli) @ selected ---
[INFO] org.example:selected:jar:1.0
[INFO] \\+- org.example:reactor-test-client:jar:1.0:test
[INFO] |  \\+- io.dropwizard.metrics:metrics-graphite:jar:4.2.40:test
[INFO] |  |  \\+- com.rabbitmq:amqp-client:jar:5.39.0:test
"""
        section, header = worker._maven_project_tree_section(output, "org.example:selected:1.0")
        self.assertEqual(header, "org.example:selected")
        components = worker._maven_components_from_tree(section)
        versions = {item["name"]: item["version"] for item in components}
        self.assertEqual(versions["amqp-client"], "5.39.0")
        self.assertNotIn("dependency-module", versions)
        self.assertNotIn("5.38.0", [item["version"] for item in components])

    def test_maven_module_snapshot_uses_reactor_and_selected_tree_section(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pom.xml").write_text("<project/>")
            module_dir = root / "selected"
            module_dir.mkdir()
            (module_dir / "pom.xml").write_text("<project/>")
            output = """[INFO] ----------------< org.example:dependency-module >----------------
[INFO] Building dependency-module 1.0
[INFO] --- maven-dependency-plugin:3.8.1:tree (default-cli) @ dependency-module ---
[INFO] org.example:dependency-module:jar:1.0
[INFO] \\+- com.rabbitmq:amqp-client:jar:5.38.0:test
[INFO] ----------------< org.example:selected >----------------
[INFO] Building selected 1.0
[INFO] --- maven-dependency-plugin:3.8.1:tree (default-cli) @ selected ---
[INFO] org.example:selected:jar:1.0
[INFO] \\+- org.example:reactor-test-client:jar:1.0:test
[INFO] |  \\+- io.dropwizard.metrics:metrics-graphite:jar:4.2.40:test
[INFO] |  |  \\+- com.rabbitmq:amqp-client:jar:5.39.0:test
"""
            with patch.object(worker, "_run", return_value={"returncode": 0, "output": output}) as run:
                snapshot, logs = worker._maven_module_snapshot(root, [{
                    "module_path": "selected", "pom": str(module_dir / "pom.xml"),
                    "coordinate": "org.example:selected:1.0"
                }])
            self.assertIn("-am", run.call_args.args[0])
            components = dict(snapshot["selected"]["components"])
            self.assertEqual(components["pkg:maven/com.rabbitmq/amqp-client@5.39.0"], "5.39.0")
            self.assertNotIn("pkg:maven/com.rabbitmq/amqp-client@5.38.0", components)
            self.assertEqual(logs["modules"][0]["selected_project_header"], "org.example:selected")
            self.assertTrue(logs["modules"][0]["target_evidence"])

    def test_reactor_tree_without_selected_project_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "did not contain the selected project"):
            worker._maven_project_tree_section(
                "[INFO] ----------------< org.example:other >----------------",
                "org.example:selected:1.0",
            )


class MavenGateEvidenceTests(unittest.TestCase):
    def test_gate_two_distinguishes_upstream_declaration_from_consumer_override(self):
        summary, evidence = worker._maven_ownership_gate_evidence([{
            "pom": "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors/pom.xml",
            "candidate_version": "5.39.0",
            "selected_modules": ["nifi-extension-bundles/nifi-graph-bundle/nifi-graph-processors"],
            "change_type": "module_scoped_dependency_management_override",
            "maven_declaration_trace": {
                "actual_version_owner": {
                    "upstream_declaration": {
                        "coordinate": "io.dropwizard.metrics:metrics-graphite:4.2.40",
                        "dependency": "com.rabbitmq:amqp-client",
                        "version_expression": "${rabbitmq.version}",
                        "property_reference": "rabbitmq.version",
                        "resolved_version": "5.35.0",
                        "editable_in_selected_source": False,
                    }
                },
                "imported_boms": [{
                    "group_id": "io.dropwizard.metrics", "artifact_id": "metrics-bom",
                    "resolved_version": "4.2.40",
                }],
                "occurrence_preflight": {
                    "selected_occurrences": 1, "all_selected_at_installed_version": True,
                    "enumeration_complete": True,
                },
                "consumer_scope": {
                    "override_scope": "selected_module_only", "reactor_inheritors": [],
                },
                "collateral_path_declarations": [{
                    "pom": "nifi-extension-bundles/nifi-graph-bundle/nifi-graph-test-clients/pom.xml",
                    "version_expression": "${amqp-client.version}",
                    "controls_selected_consumer": False,
                }],
                "consumer_assessment": "selected_module_only_no_reactor_inheritors",
            },
        }])
        joined = "\\n".join(evidence)
        self.assertIn("metrics-graphite:4.2.40", joined)
        self.assertIn("${rabbitmq.version}", joined)
        self.assertIn("5.35.0", joined)
        self.assertIn("metrics-bom:4.2.40", joined)
        self.assertIn("consumer-side override", summary)
        self.assertIn("nifi-graph-test-clients/pom.xml", joined)
        self.assertIn("controls selected consumer=False", joined)

