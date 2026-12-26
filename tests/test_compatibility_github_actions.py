import os
import unittest
from unittest.mock import patch

from scripts.remediation.github_actions import dispatch_compatibility_workflow


class GitHubActionsDispatchTests(unittest.TestCase):
    def test_rejects_invalid_job_identifier_before_network_access(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "job identifier"):
                dispatch_compatibility_workflow("../not-a-job")

    def test_requires_explicit_central_repository(self):
        with patch.dict(os.environ, {"EOSA_GITHUB_ACTIONS_REPOSITORY": ""}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "EOSA_GITHUB_ACTIONS_REPOSITORY"):
                dispatch_compatibility_workflow("123e4567-e89b-12d3-a456-426614174000")

    def test_rejects_malformed_central_repository(self):
        with patch.dict(os.environ, {"EOSA_GITHUB_ACTIONS_REPOSITORY": "owner/repo/extra"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "owner/repository"):
                dispatch_compatibility_workflow("123e4567-e89b-12d3-a456-426614174000")


if __name__ == "__main__":
    unittest.main()
