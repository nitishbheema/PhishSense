import asyncio
import json
import os
import sys
import unittest
from unittest.mock import patch

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from threat_reputation import ThreatReputationEngine


class FakeVtResponse:
    def __init__(self, status_code, payload=None, json_raises=False):
        self.status_code = status_code
        self._payload = payload
        self._json_raises = json_raises

    def json(self):
        if self._json_raises:
            raise ValueError("Invalid JSON")
        return self._payload


class VirusTotalIntegrationTests(unittest.TestCase):
    def _make_engine(self, api_key="vt-test-key-not-real", tier="PUBLIC"):
        engine = ThreatReputationEngine()
        engine.web_risk_api_key = None
        engine.abuse_ch_api_key = None
        engine.virustotal_api_key = api_key
        engine.virustotal_tier = tier
        return engine

    def test_opt_out_never_queries_virustotal(self):
        engine = self._make_engine()
        with patch("threat_reputation.httpx.AsyncClient.get") as mock_get, \
             patch("threat_reputation.threat_intel.check_threat", return_value={"is_known_threat": False}):
            rep = asyncio.run(engine.evaluate_reputation("https://example.com/login?token=secret123", include_virustotal=False))
            mock_get.assert_not_called()
            vt = rep["virustotal_report"]
            self.assertEqual(vt["status"], "NOT_REQUESTED")
            self.assertEqual(vt["domain"], "example.com")

    def test_missing_api_key_returns_not_configured(self):
        engine = self._make_engine(api_key="")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VIRUSTOTAL_API_KEY", None)
            with patch("threat_reputation.httpx.AsyncClient.get") as mock_get, \
                 patch("threat_reputation.threat_intel.check_threat", return_value={"is_known_threat": False}):
                rep = asyncio.run(engine.evaluate_reputation("https://example.com", include_virustotal=True))
                mock_get.assert_not_called()
                self.assertEqual(rep["virustotal_report"]["status"], "NOT_CONFIGURED")

    def test_malicious_domain_report_with_multiple_engines(self):
        engine = self._make_engine()
        payload = {
            "data": {
                "id": "evil-phish.example",
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 4,
                        "suspicious": 1,
                        "harmless": 10,
                        "undetected": 5,
                        "timeout": 1,
                    },
                    "last_analysis_results": {
                        "AlphaAV": {"category": "malicious", "result": "phishing", "method": "blacklist", "engine_version": "1.2"},
                        "BetaSec": {"category": "malicious", "result": "malware", "method": "blacklist", "engine_version": "2.0"},
                        "GammaGuard": {"category": "malicious", "result": "phishing", "method": "heuristic", "engine_version": "3.1"},
                        "DeltaScan": {"category": "malicious", "result": "malicious", "method": "blacklist", "engine_version": "1.0"},
                        "Epsilon": {"category": "suspicious", "result": "suspicious", "method": "heuristic", "engine_version": "4.0"},
                        "ZetaClean": {"category": "harmless", "result": "clean", "method": "blacklist", "engine_version": "5.0"},
                        "EtaUnknown": {"category": "undetected", "result": "unrated", "method": "blacklist", "engine_version": "1.1"},
                    },
                    "last_analysis_date": 1765500000,
                    "creation_date": 1700000000,
                    "reputation": -42,
                    "total_votes": {"harmless": 1, "malicious": 19},
                    "categories": {"Forcepoint ThreatSeeker": "phishing"},
                },
            }
        }

        async def fake_get(self_client, url, headers=None, **kwargs):
            self.assertEqual(url, "https://www.virustotal.com/api/v3/domains/evil-phish.example")
            self.assertEqual(headers.get("x-apikey"), "vt-test-key-not-real")
            return FakeVtResponse(200, payload)

        with patch("threat_reputation.httpx.AsyncClient.get", new=fake_get), \
             patch("threat_reputation.threat_intel.check_threat", return_value={"is_known_threat": False}):
            rep = asyncio.run(
                engine.evaluate_reputation("https://user:pass@www.evil-phish.example:8443/path?token=abc", include_virustotal=True)
            )

        vt = rep["virustotal_report"]
        self.assertEqual(vt["status"], "SUCCESS")
        self.assertEqual(vt["domain"], "evil-phish.example")
        self.assertEqual(vt["malicious"], 4)
        self.assertEqual(vt["suspicious"], 1)
        self.assertEqual(vt["harmless"], 10)
        self.assertEqual(vt["undetected"], 5)
        self.assertEqual(vt["timeout"], 1)
        self.assertEqual(vt["total_engines"], 7)
        self.assertEqual(vt["reputation"], -42)
        self.assertEqual(vt["total_votes"], {"harmless": 1, "malicious": 19})
        self.assertIsNotNone(vt["last_analysis_date"])
        self.assertIsNotNone(vt["creation_date"])
        self.assertEqual(len(vt["engine_results"]), 7)
        self.assertEqual(rep["risk_level"], "HIGH")
        self.assertTrue(rep["is_known_threat"])
        self.assertNotIn("vt-test-key-not-real", json.dumps(rep))

    def test_suspicious_domain_report(self):
        engine = self._make_engine()
        payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 1, "suspicious": 2, "harmless": 20, "undetected": 5, "timeout": 0},
                    "last_analysis_results": {
                        "VendorA": {"category": "malicious", "result": "phishing", "method": "blacklist", "engine_version": "1.0"},
                        "VendorB": {"category": "suspicious", "result": "suspicious", "method": "heuristic", "engine_version": "1.0"},
                        "VendorC": {"category": "suspicious", "result": "suspicious", "method": "heuristic", "engine_version": "1.0"},
                    },
                    "last_analysis_date": 1765500000,
                }
            }
        }

        async def fake_get(self_client, url, headers=None, **kwargs):
            return FakeVtResponse(200, payload)

        with patch("threat_reputation.httpx.AsyncClient.get", new=fake_get), \
             patch("threat_reputation.threat_intel.check_threat", return_value={"is_known_threat": False}):
            rep = asyncio.run(engine.evaluate_reputation("https://suspicious.example", include_virustotal=True))

        self.assertEqual(rep["virustotal_report"]["status"], "SUCCESS")
        self.assertEqual(rep["risk_level"], "MEDIUM")
        self.assertFalse(rep["is_known_threat"])
        self.assertEqual(len(rep["matches"]), 1)

    def test_zero_malicious_and_undetected_engines(self):
        engine = self._make_engine()
        payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 45, "undetected": 15, "timeout": 0},
                    "last_analysis_results": {
                        "CleanEngine": {"category": "harmless", "result": "clean", "method": "blacklist", "engine_version": "1.0"},
                        "SilentEngine": {"category": "undetected", "result": "unrated", "method": "blacklist", "engine_version": "2.0"},
                    },
                    "last_analysis_date": 1765500000,
                }
            }
        }

        async def fake_get(self_client, url, headers=None, **kwargs):
            return FakeVtResponse(200, payload)

        with patch("threat_reputation.httpx.AsyncClient.get", new=fake_get), \
             patch("threat_reputation.threat_intel.check_threat", return_value={"is_known_threat": False}):
            rep = asyncio.run(engine.evaluate_reputation("https://example.com", include_virustotal=True))

        vt = rep["virustotal_report"]
        self.assertEqual(vt["status"], "SUCCESS")
        self.assertEqual(vt["malicious"], 0)
        self.assertEqual(vt["harmless"], 45)
        self.assertEqual(vt["undetected"], 15)
        self.assertEqual([e["category"] for e in vt["engine_results"]], ["harmless", "undetected"])
        self.assertEqual(rep["matches"], [])

    def test_http_error_statuses_handled_explicitly(self):
        cases = [
            (401, "AUTH_FAILED"),
            (403, "FORBIDDEN"),
            (404, "NO_REPORT"),
            (429, "RATE_LIMITED"),
        ]
        for code, expected_status in cases:
            engine = self._make_engine()
            calls = 0

            async def fake_get(self_client, url, headers=None, **kwargs):
                nonlocal calls
                calls += 1
                return FakeVtResponse(code, {})

            with patch("threat_reputation.httpx.AsyncClient.get", new=fake_get), \
                 patch("threat_reputation.threat_intel.check_threat", return_value={"is_known_threat": False}):
                rep = asyncio.run(engine.evaluate_reputation(f"https://domain-{code}.example", include_virustotal=True))

            self.assertEqual(rep["virustotal_report"]["status"], expected_status)
            self.assertEqual(calls, 1, f"HTTP {code} must not be retried")

    def test_network_timeout_handled(self):
        engine = self._make_engine()

        async def fake_get(self_client, url, headers=None, **kwargs):
            raise httpx.ReadTimeout("Timed out")

        with patch("threat_reputation.httpx.AsyncClient.get", new=fake_get), \
             patch("threat_reputation.threat_intel.check_threat", return_value={"is_known_threat": False}):
            rep = asyncio.run(engine.evaluate_reputation("https://timeout.example", include_virustotal=True))

        self.assertEqual(rep["virustotal_report"]["status"], "TIMEOUT")

    def test_malformed_response_handled(self):
        engine = self._make_engine()

        async def fake_get(self_client, url, headers=None, **kwargs):
            return FakeVtResponse(200, json_raises=True)

        with patch("threat_reputation.httpx.AsyncClient.get", new=fake_get), \
             patch("threat_reputation.threat_intel.check_threat", return_value={"is_known_threat": False}):
            rep = asyncio.run(engine.evaluate_reputation("https://malformed.example", include_virustotal=True))

        self.assertEqual(rep["virustotal_report"]["status"], "PROVIDER_ERROR")

    def test_cache_and_rate_limit_guard(self):
        engine = self._make_engine(tier="PUBLIC")
        calls = 0

        async def fake_get(self_client, url, headers=None, **kwargs):
            nonlocal calls
            calls += 1
            return FakeVtResponse(200, {
                "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 5, "undetected": 0, "timeout": 0}, "last_analysis_results": {}}}
            })

        with patch("threat_reputation.httpx.AsyncClient.get", new=fake_get), \
             patch("threat_reputation.threat_intel.check_threat", return_value={"is_known_threat": False}):
            # 1st query populates cache
            r1 = asyncio.run(engine.evaluate_reputation("https://cached.example", include_virustotal=True))
            # 2nd query for same domain hits 15m cache
            r2 = asyncio.run(engine.evaluate_reputation("https://www.cached.example/other", include_virustotal=True))
            self.assertFalse(r1["virustotal_report"]["cached"])
            self.assertTrue(r2["virustotal_report"]["cached"])
            self.assertEqual(calls, 1)

            # 3 more distinct domains reach the 4 req/min limit, 5th distinct is blocked locally
            for i in range(3):
                asyncio.run(engine.evaluate_reputation(f"https://d{i}.example", include_virustotal=True))
            r_blocked = asyncio.run(engine.evaluate_reputation("https://d99.example", include_virustotal=True))
            self.assertEqual(r_blocked["virustotal_report"]["status"], "RATE_LIMITED")
            self.assertEqual(calls, 4)


if __name__ == "__main__":
    unittest.main()
