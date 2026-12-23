import io
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from scripts.ingest_assessment_evidence import post_json


class _Response:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self):
        return b'{"status":"evidence_attached","component_count":1}'


class EvidenceIngestionRetryTests(unittest.TestCase):
    def test_retries_bad_gateway_and_accepts_confirmed_persistence(self):
        calls = []

        def fake_urlopen(request, timeout):
            calls.append((request.full_url, timeout))
            if len(calls) == 1:
                raise HTTPError(
                    request.full_url, 502, "Bad Gateway",
                    {"Retry-After": "0"}, io.BytesIO(b"upstream temporarily unavailable"),
                )
            return _Response()

        with patch("scripts.ingest_assessment_evidence.urllib.request.urlopen", side_effect=fake_urlopen):
            with patch("scripts.ingest_assessment_evidence.time.sleep") as sleep:
                result = post_json("https://eosa.example/api/evidence", "token", {"assessment_id": "a1"})

        self.assertEqual(result["status"], "evidence_attached")
        self.assertEqual(len(calls), 2)
        sleep.assert_called_once_with(0.0)

    def test_does_not_retry_permanent_client_errors(self):
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request.full_url)
            raise HTTPError(
                request.full_url, 400, "Bad Request",
                {}, io.BytesIO(b"invalid evidence document"),
            )

        with patch("scripts.ingest_assessment_evidence.urllib.request.urlopen", side_effect=fake_urlopen):
            with patch("scripts.ingest_assessment_evidence.time.sleep") as sleep:
                with self.assertRaisesRegex(RuntimeError, "HTTP 400"):
                    post_json("https://eosa.example/api/evidence", "token", {"assessment_id": "a1"})

        self.assertEqual(len(calls), 1)
        sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
