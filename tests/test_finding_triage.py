import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from scripts.finding_triage import (
    apply_decision, initialise_ledger, stable_finding_id
)


def finding():
    return {
        "ecosystem": "maven", "package_name": "example-lib",
        "package_version": "1.0.0", "purl": "pkg:maven/example-lib@1.0.0",
        "primary_advisory_id": "CVE-2026-12345",
        "advisory_ids": ["CVE-2026-12345", "GHSA-abcd"],
        "severity": "HIGH", "scanner_sources": ["osv-source"],
        "source_files": ["pom.xml"]
    }


class FindingTriageTests(unittest.TestCase):
    def setUp(self):
        self.ledger = initialise_ledger({"findings": [finding()]})
        self.finding_id = self.ledger["findings"][0]["finding_id"]

    def decide(self, state, **kwargs):
        return apply_decision(
            self.ledger, self.finding_id, state,
            kwargs.get("rationale", "Reviewed against affected-version evidence."),
            kwargs.get("reviewer", "reviewer@example.test"),
            kwargs.get("evidence", ["evidence/advisory-review.md"]),
            kwargs.get("decided_at", "2026-12-13T10:00:00Z"),
            kwargs.get("review_by")
        )

    def test_stable_id_is_deterministic(self):
        self.assertEqual(stable_finding_id(finding()), stable_finding_id(finding()))

    def test_stable_id_ignores_scanner_and_source_path(self):
        changed = finding()
        changed["scanner_sources"] = ["osv-sbom"]
        changed["source_files"] = ["different/lockfile.json"]
        self.assertEqual(stable_finding_id(finding()), stable_finding_id(changed))

    def test_stable_id_changes_with_version_or_advisory(self):
        changed = finding()
        changed["package_version"] = "2.0.0"
        self.assertNotEqual(stable_finding_id(finding()), stable_finding_id(changed))
        changed = finding()
        changed["primary_advisory_id"] = "CVE-2026-99999"
        self.assertNotEqual(stable_finding_id(finding()), stable_finding_id(changed))

    def test_initial_record_is_unknown_and_needs_review(self):
        item = self.ledger["findings"][0]
        self.assertEqual(item["applicability"], "unknown")
        self.assertEqual(item["triage_status"], "needs_review")
        self.assertEqual(item["decision_history"], [])

    def test_valid_lifecycle_and_append_only_history(self):
        self.decide("applicable")
        self.decide("remediated", rationale="Upgrade applied and build evidence recorded.")
        self.decide("retested", rationale="Retest confirms the advisory no longer matches.")
        item = self.ledger["findings"][0]
        self.assertEqual(item["triage_status"], "retested")
        self.assertEqual(item["applicability"], "applicable")
        self.assertEqual(len(item["decision_history"]), 3)

    def test_not_applicable_requires_evidence_and_can_be_reopened(self):
        with self.assertRaisesRegex(ValueError, "evidence reference"):
            self.decide("not_applicable", evidence=[])
        self.decide("not_applicable")
        self.decide("needs_review", rationale="New package provenance requires reassessment.")
        self.assertEqual(self.ledger["findings"][0]["applicability"], "unknown")

    def test_invalid_transition_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Invalid triage transition"):
            self.decide("retested")

    def test_decision_requires_reviewer_and_rationale(self):
        with self.assertRaisesRegex(ValueError, "rationale and reviewer"):
            self.decide("applicable", rationale=" ", reviewer="")

    def test_exception_requires_review_date_and_applicability(self):
        with self.assertRaisesRegex(ValueError, "review_by"):
            self.decide("accepted_exception")
        with self.assertRaisesRegex(ValueError, "Invalid triage transition"):
            self.decide("accepted_exception", review_by="2027-01-31")
        self.decide("applicable")
        self.decide("accepted_exception", review_by="2027-01-31")
        self.assertEqual(self.ledger["findings"][0]["triage_status"], "accepted_exception")

    def test_ledger_conforms_to_schema(self):
        schema_path = Path(__file__).resolve().parents[1] / "evidence/schemas/finding-triage.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(self.ledger)

    def test_unknown_finding_id_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "found 0"):
            apply_decision(self.ledger, "EOSA-00000000000000000000", "applicable",
                           "Reason", "reviewer", ["evidence.md"])


if __name__ == "__main__":
    unittest.main()
