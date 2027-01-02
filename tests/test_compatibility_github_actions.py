import os
import unittest
from unittest.mock import MagicMock, patch

from scripts.remediation.github_actions import dispatch_compatibility_workflow


class GitHubActionsDispatchTests(unittest.TestCase):
    def test_rejects_invalid_job_identifier_before_network_access(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "job identifier"):
                dispatch_compatibility_workflow("../not-a-job", "demo", 1)

    def test_requires_explicit_central_repository(self):
        with patch.dict(os.environ, {"EOSA_GITHUB_ACTIONS_REPOSITORY": ""}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "EOSA_GITHUB_ACTIONS_REPOSITORY"):
                dispatch_compatibility_workflow("123e4567-e89b-12d3-a456-426614174000", "demo", 1)

    def test_rejects_malformed_central_repository(self):
        with patch.dict(os.environ, {"EOSA_GITHUB_ACTIONS_REPOSITORY": "owner/repo/extra"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "owner/repository"):
                dispatch_compatibility_workflow("123e4567-e89b-12d3-a456-426614174000", "demo", 1)

    def test_dispatch_sends_package_name_and_package_run_number(self):
        env = {
            "EOSA_GITHUB_ACTIONS_REPOSITORY": "mountaingoat-oss/enterprise-open-source-assurance",
            "EOSA_GITHUB_APP_ID": "123",
            "EOSA_GITHUB_APP_INSTALLATION_ID": "456",
            "EOSA_GITHUB_APP_PRIVATE_KEY": "unused-in-test",
        }
        client = MagicMock()
        response = MagicMock()
        response.status_code = 204
        client.post.return_value = response
        context = MagicMock()
        context.__enter__.return_value = client
        with patch.dict(os.environ, env, clear=True), \
             patch("scripts.remediation.github_actions.httpx.Client", return_value=context), \
             patch("scripts.remediation.github_actions._installation_token", return_value="installation-token"):
            result = dispatch_compatibility_workflow("123e4567-e89b-12d3-a456-426614174000", "io.jsonwebtoken:jjwt-impl", 3)
        dispatch_call = client.post.call_args
        self.assertTrue(dispatch_call.args[0].endswith("/actions/workflows/compatibility-validation.yml/dispatches"))
        self.assertEqual(dispatch_call.kwargs["json"], {
            "ref": "main",
            "inputs": {
                "job_id": "123e4567-e89b-12d3-a456-426614174000",
                "package_name": "io.jsonwebtoken:jjwt-impl",
                "package_run_number": "3",
            },
        })
        self.assertEqual(result["dispatch_accepted"], True)
        self.assertEqual(result["run_name"], "EOSA Central Compatibility Validation — io.jsonwebtoken:jjwt-impl #3")

    def test_rejects_invalid_package_run_number(self):
        with self.assertRaisesRegex(ValueError, "run number"):
            dispatch_compatibility_workflow("123e4567-e89b-12d3-a456-426614174000", "demo", 0)

    def test_rejects_empty_package_name_after_sanitization(self):
        with self.assertRaisesRegex(ValueError, "package name"):
            dispatch_compatibility_workflow("123e4567-e89b-12d3-a456-426614174000", "***", 1)


if __name__ == "__main__":
    unittest.main()
