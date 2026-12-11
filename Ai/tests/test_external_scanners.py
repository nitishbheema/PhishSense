import asyncio
import os
import sys
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from external_scanners import UrlscanProvider, _validate_url_syntax, build_manual_provider_links


class FakeResponse:
    status_code = 200

    @staticmethod
    def json():
        return {"uuid": "12345678-1234-1234-1234-1234567890ab", "result": "https://urlscan.io/result/12345678-1234-1234-1234-1234567890ab/"}

    @staticmethod
    def raise_for_status():
        return None


class FakeAsyncClient:
    last_json = None

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def post(self, url, headers=None, json=None):
        FakeAsyncClient.last_json = json
        return FakeResponse()


class ExternalScannerTests(unittest.TestCase):
    def test_rejects_non_http_scheme(self):
        with self.assertRaises(ValueError):
            _validate_url_syntax("file:///etc/passwd")

    def test_rejects_localhost(self):
        with self.assertRaises(ValueError):
            _validate_url_syntax("http://localhost/admin")

    def test_rejects_private_ip(self):
        with self.assertRaises(ValueError):
            _validate_url_syntax("http://192.168.1.10/")

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(ValueError):
            _validate_url_syntax("https://user:pass@example.com/")

    def test_rejects_sensitive_query_parameters(self):
        with self.assertRaises(ValueError):
            _validate_url_syntax("https://example.com/reset?token=private-value")

    def test_manual_links_are_domain_scoped(self):
        links = build_manual_provider_links("example.com")
        self.assertEqual({item["provider"] for item in links}, {
            "VirusTotal", "Google Safe Browsing Transparency Report", "Sucuri SiteCheck",
            "Cisco Talos Reputation Center", "urlscan.io Historical Search"
        })
        self.assertTrue(all("secret" not in item["url"] for item in links))

    def test_missing_key_does_not_claim_scan(self):
        with patch.dict(os.environ, {}, clear=True):
            result = asyncio.run(UrlscanProvider().submit_scan("https://example.com"))
        self.assertEqual(result["status"], "NOT_CONFIGURED")

    def test_submission_requests_private_visibility_only(self):
        with patch.dict(os.environ, {"URLSCAN_API_KEY": "unit-test-key"}, clear=True), \
             patch("external_scanners._host_resolves_only_to_public_ips", new=AsyncMock(return_value=True)), \
             patch("external_scanners.httpx.AsyncClient", FakeAsyncClient):
            result = asyncio.run(UrlscanProvider().submit_scan("https://example.com"))
        self.assertEqual(result["status"], "SUBMITTED")
        self.assertEqual(FakeAsyncClient.last_json["visibility"], "private")


if __name__ == "__main__":
    unittest.main()
