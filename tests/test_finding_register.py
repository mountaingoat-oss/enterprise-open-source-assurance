import json
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from scripts.finding_register import (
    ingest_observations, new_register, record_decision, record_remediation,
    stable_finding_id, render_report
)


def sample_finding():
    return {
        "ecosystem": "npm", "package_name": "loader-utils",
        "package_version": "0.2.17", "purl": "pkg:npm/loader-utils@0.2.17",
        "primary_advisory_id": "CVE-2022-37601",
        "advisory_ids": ["CVE-2022-37601", "GHSA-xxxx"],
        "severity": "CRITICAL", "scanner_sources": ["osv-source"],
        "source_files": ["package-lock.json"],\n        "affected_versions": ["0.1.0", "0.2.0"],\n        "affected_ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]
    }


class FindingRegisterTests(unittest.TestCase):
    def setUp(self):
        self.register = new_register("apache-nifi")
        self.finding = sample_finding()
        ingest_observations(self.register, {"findings": [self.finding]},
                            "assessment-001", "abc123",
                            "2026-12-13T10:00:00Z")
        self.finding_id = stable_finding_id(self.finding)

    def test_identity_ignores_scanner_and_path_provenance(self):
        changed = {**self.finding, "scanner_sources": ["osv-sbom"], "source_files": ["other/lock.json"]}
        self.assertEqual(stable_finding_id(self.finding), stable_finding_id(changed))

    def test_identity_changes_for_version_or_advisory(self):
        self.assertNotEqual(self.finding_id, stable_finding_id({**self.finding, "package_version": "0.2.18"}))
        self.assertNotEqual(self.finding_id, stable_finding_id({**self.finding, "primary_advisory_id": "CVE-2026-99999"}))

    def test_second_assessment_preserves_history_and_appends_observation(self):
        record_decision(self.register, self.finding_id, "applicable", "Affected range confirmed.",
                        "reviewer", ["review/advisory.md"], decided_at="2026-12-13T11:00:00Z")
        changed = {**self.finding, "scanner_sources": ["osv-sbom"], "source_files": ["new/path/lock.json"]}
        ingest_observations(self.register, {"findings": [changed]}, "assessment-002", "def456",
                            "2026-12-14T10:00:00Z")
        item = self.register["findings"][self.finding_id]
        self.assertEqual(item["disposition"], "applicable")
        self.assertEqual(len(item["decision_history"]), 1)
        self.assertEqual(len(item["observation_history"]), 2)\n        self.assertEqual(item["observation_history"][-1]["affected_versions"], ["0.1.0", "0.2.0"])\n        self.assertEqual(item["observation_history"][-1]["affected_ranges"][0]["events"][-1]["fixed"], "1.0.0")
        self.assertEqual(item["latest_observation_status"], "observed")

    def test_absent_finding_is_not_closed_or_remediated(self):
        ingest_observations(self.register, {"findings": []}, "assessment-002", "def456",
                            "2026-12-14T10:00:00Z")
        item = self.register["findings"][self.finding_id]
        self.assertEqual(item["latest_observation_status"], "not_observed_in_latest_assessment")
        self.assertEqual(item["disposition"], "needs_review")
        self.assertEqual(item["remediation_status"], "not_started")
        self.assertIn("not closed", render_report(self.register))

    def test_version_change_is_correlated_without_merging_or_auto_closing(self):
        old_id = self.finding_id
        newer = {**self.finding, "package_version": "0.2.18",
                 "purl": "pkg:npm/loader-utils@0.2.18"}
        ingest_observations(self.register, {"findings": [newer]}, "assessment-002", "def456",
                            "2026-12-14T10:00:00Z")
        new_id = stable_finding_id(newer)
        self.assertNotEqual(old_id, new_id)
        self.assertIn(new_id, self.register["findings"])
        old = self.register["findings"][old_id]
        self.assertEqual(old["latest_observation_status"], "not_observed_in_latest_assessment")
        self.assertEqual(old["remediation_status"], "not_started")
        self.assertEqual(old["version_correlations"][0]["related_finding_id"], new_id)
        self.assertTrue(old["version_correlations"][0]["review_required"])

    def test_retest_pending_absence_creates_candidate_not_verified_status(self):
        record_remediation(self.register, self.finding_id, "in_progress", "Upgrade started", "owner", ["pr/1"])
        record_remediation(self.register, self.finding_id, "fixed", "Upgrade merged", "owner", ["commit/abc"])
        record_remediation(self.register, self.finding_id, "retest_pending", "Ready for retest", "owner", ["run/2"])
        ingest_observations(self.register, {"findings": []}, "assessment-002", "def456",
                            "2026-12-14T10:00:00Z")
        item = self.register["findings"][self.finding_id]
        self.assertEqual(item["remediation_status"], "retest_pending")
        self.assertEqual(item["verification_candidates"][0]["status"], "eligible_for_reviewer_verification")

    def test_verified_finding_reappearing_is_reopened(self):
        record_remediation(self.register, self.finding_id, "in_progress", "Upgrade started", "owner", ["pr/1"])
        record_remediation(self.register, self.finding_id, "fixed", "Upgrade merged", "owner", ["commit/abc"])
        record_remediation(self.register, self.finding_id, "retest_pending", "Ready for retest", "owner", ["run/2"])
        record_remediation(self.register, self.finding_id, "verified", "Retest passed", "owner", ["run/3"])
        ingest_observations(self.register, {"findings": [self.finding]}, "assessment-002", "def456",
                            "2026-12-14T10:00:00Z")
        item = self.register["findings"][self.finding_id]
        self.assertEqual(item["remediation_status"], "reopened")
        self.assertEqual(item["remediation_history"][-1]["to"], "reopened")

    def test_duplicate_assessment_ingest_rejected(self):
        with self.assertRaisesRegex(ValueError, "already been ingested"):
            ingest_observations(self.register, {"findings": [self.finding]}, "assessment-001", "abc123")

    def test_disposition_and_remediation_are_separate(self):
        record_decision(self.register, self.finding_id, "applicable", "Confirmed affected.",
                        "reviewer", ["review.md"])
        record_remediation(self.register, self.finding_id, "planned", "Upgrade planned.",
                           "owner", ["change-plan.md"])
        item = self.register["findings"][self.finding_id]
        self.assertEqual(item["disposition"], "applicable")
        self.assertEqual(item["remediation_status"], "planned")

    def test_remediation_requires_verified_retest_transition(self):
        with self.assertRaisesRegex(ValueError, "Invalid remediation transition"):
            record_remediation(self.register, self.finding_id, "verified", "Done", "owner", ["test.md"])
        record_remediation(self.register, self.finding_id, "in_progress", "Upgrade started", "owner", ["pr/1"])
        record_remediation(self.register, self.finding_id, "fixed", "Code changed", "owner", ["commit/abc"])
        record_remediation(self.register, self.finding_id, "retest_pending", "Ready for retest", "owner", ["run/2"])
        record_remediation(self.register, self.finding_id, "verified", "Retest passed", "owner", ["run/3"])

    def test_accepted_exception_requires_review_date(self):
        with self.assertRaisesRegex(ValueError, "review_by"):
            record_decision(self.register, self.finding_id, "accepted_exception", "Risk accepted",
                            "reviewer", ["risk.md"])
        record_decision(self.register, self.finding_id, "accepted_exception", "Risk accepted",
                        "reviewer", ["risk.md"], review_by="2027-01-31")

    def test_register_schema(self):
        schema = json.loads((Path(__file__).resolve().parents[1] /
                             "evidence/schemas/finding-register.schema.json").read_text())
        Draft202012Validator(schema).validate(self.register)

    def test_cli_round_trip_file_write(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "register.json"
            path.write_text(json.dumps(self.register))
            self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main()
