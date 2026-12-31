import unittest

from scripts.osv_severity import severity_from_advisory


class OsvSeverityTests(unittest.TestCase):
    def test_database_specific_severity_is_preferred(self):
        result = severity_from_advisory({
            "database_specific": {"severity": "HIGH"},
            "severity": [{"type": "CVSS_V3", "score": 9.8}],
        })
        self.assertEqual(result["severity"], "HIGH")
        self.assertEqual(result["severity_source"], "OSV database_specific.severity")

    def test_medium_is_normalized_to_moderate(self):
        result = severity_from_advisory({"database_specific": {"severity": "medium"}})
        self.assertEqual(result["severity"], "MODERATE")

    def test_numeric_cvss_score_is_mapped_to_severity(self):
        result = severity_from_advisory({
            "severity": [{"type": "CVSS_V3", "score": 8.1}]
        })
        self.assertEqual(result["severity"], "HIGH")
        self.assertEqual(result["cvss_score"], 8.1)
        self.assertEqual(result["severity_source"], "CVSS base score")

    def test_cvss_vector_is_retained_but_not_guessed(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        result = severity_from_advisory({
            "severity": [{"type": "CVSS_V3", "score": vector}]
        })
        self.assertEqual(result["severity"], "UNKNOWN")
        self.assertEqual(result["cvss_vector"], vector)

    def test_missing_severity_is_explicitly_unknown(self):
        result = severity_from_advisory({"id": "GHSA-example"})
        self.assertEqual(result["severity"], "UNKNOWN")
        self.assertEqual(result["severity_source"], "not supplied")


if __name__ == "__main__":
    unittest.main()
