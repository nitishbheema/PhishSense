"""
threat_reputation.py — Multi-Feed Phishing & Malware Reputation Module

Integrates and evaluates:
  1. OpenPhish Community Feed (Non-commercial / Academic research use)
  2. URLhaus Community API v1 (requires Auth-Key; legacy downloads returned 410 Gone)
  3. Google Web Risk API (Commercial enterprise successor to deprecated Safe Browsing v4)
  4. VirusTotal Passive Domain Intelligence (v3 /domains/{domain}, opt-in only, 15m cache, 4 req/min guard)
  5. Persistent local threat cache (3,780+ known indicators)

Strict compliance:
  - Never uploads user URLs or private query parameters to public indexing scanners.
  - Never queries VirusTotal unless the user explicitly opts in (include_virustotal=True).
  - Never reports an unconfigured, unrequested, or mocked integration as live-verified.
  - Distinguishes exact URL matches from domain-level reputation.
  - Missing reports or undetected results are never represented as guaranteed clean.
"""

import os
import re
import time
import ipaddress
import logging
from collections import deque
import httpx
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse

from threat_intel import threat_intel

log = logging.getLogger("phishsense-threat-reputation")

VT_CACHE_TTL_SECONDS = 15 * 60  # 15 minutes
VT_PUBLIC_RPM_LIMIT = 4         # VirusTotal Public API: 4 requests/minute
VT_CATEGORY_ORDER = {
    "malicious": 0,
    "suspicious": 1,
    "harmless": 2,
    "undetected": 3,
    "timeout": 4,
}


def _normalize_domain(url_or_domain: str) -> str:
    """Extract normalized public hostname without scheme, port, credentials, path, or query."""
    raw = (url_or_domain or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_public_domain(hostname: str) -> bool:
    """Reject empty, localhost, .local/.internal, malformed hosts, and non-global IP hosts."""
    if not hostname or len(hostname) > 253:
        return False
    if any(ch.isspace() for ch in hostname):
        return False
    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(
        (".localhost", ".local", ".internal", ".home.arpa")
    ):
        return False
    try:
        ip = ipaddress.ip_address(hostname)
        return ip.is_global
    except ValueError:
        labels = hostname.split(".")
        if len(labels) < 2:
            return False
        try:
            ascii_labels = [lbl.encode("idna").decode("ascii").lower() for lbl in labels]
        except Exception:
            return False
        return all(bool(_DOMAIN_LABEL_RE.match(lbl)) for lbl in ascii_labels)


def _format_vt_timestamp(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
        except Exception:
            return None
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


class ThreatReputationEngine:
    def __init__(self):
        self.web_risk_api_key = os.getenv("GOOGLE_WEB_RISK_API_KEY") or os.getenv("WEB_RISK_API_KEY")
        self.virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY")
        self.virustotal_tier = (os.getenv("VIRUSTOTAL_TIER") or "PUBLIC").upper()
        self.abuse_ch_api_key = os.getenv("ABUSE_CH_API_KEY") or os.getenv("URLHAUS_API_KEY")
        self.timeout = 6.0  # Safe timeout for external network requests
        self._vt_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}
        self._vt_request_timestamps: deque = deque()

    def _get_virustotal_api_key(self) -> str:
        if self.virustotal_api_key is not None:
            return self.virustotal_api_key.strip()
        return (os.getenv("VIRUSTOTAL_API_KEY") or "").strip()

    def _get_virustotal_tier(self) -> str:
        return (self.virustotal_tier or os.getenv("VIRUSTOTAL_TIER") or "PUBLIC").strip().upper()

    def _build_vt_match_from_report(self, report: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Apply existing PhishSense risk thresholds to a successful VirusTotal report."""
        if report.get("status") != "SUCCESS":
            return None
        malicious_votes = int(report.get("malicious") or 0)
        suspicious_votes = int(report.get("suspicious") or 0)
        tier_notice = f"VirusTotal ({self._get_virustotal_tier()} API)"
        updated_at = report.get("last_analysis_date") or datetime.now(timezone.utc).isoformat()

        if malicious_votes >= 3:
            return {
                "source": tier_notice,
                "match_type": "DOMAIN",
                "confirmed": True,
                "threat_type": f"Domain flagged malicious by {malicious_votes} security vendors",
                "feed_last_updated": updated_at,
                "details": f"{malicious_votes} security engines flagged domain as malicious (suspicious: {suspicious_votes})."
            }
        if malicious_votes >= 1 or suspicious_votes >= 2:
            return {
                "source": tier_notice,
                "match_type": "DOMAIN",
                "confirmed": False,
                "threat_type": "Domain marked suspicious by security vendors",
                "feed_last_updated": updated_at,
                "details": f"{malicious_votes} vendor(s) flagged malicious, {suspicious_votes} flagged suspicious."
            }
        return None

    async def evaluate_reputation(self, url: str, include_virustotal: bool = False) -> Dict[str, Any]:
        """
        Evaluates a URL across active threat intelligence providers with strict compliance.
        VirusTotal is queried ONLY when include_virustotal=True (explicit user opt-in).
        """
        hostname = _normalize_domain(url)

        matches: List[Dict[str, Any]] = []
        sources_checked: List[str] = [
            "OpenPhish (Community Feed - Academic/Research use only)",
            "PhishSense Local Curated Threat DB"
        ]

        # ── 1. Check Local & Live Cached Threat DB ────────────────────────────
        local_match = threat_intel.check_threat(url)
        feed_status = threat_intel.get_status()
        last_feed_update = feed_status.get("feed_stats", {}).get("last_sync_timestamp", "Persistent Cache")

        if local_match.get("is_known_threat"):
            match_type = local_match.get("match_type", "EXACT_URL")
            source = local_match.get("source", "Threat Intelligence Cache")
            matches.append({
                "source": source,
                "match_type": match_type,
                "confirmed": True,
                "threat_type": local_match.get("threat_type", "Phishing / Malware Distribution"),
                "feed_last_updated": last_feed_update,
                "details": f"Target was identified in active threat database: {source} (Match type: {match_type})"
            })

        # ── 2. URLhaus Community API v1 (Live Check) ─────────────────────────
        if self.abuse_ch_api_key:
            sources_checked.append("URLhaus Abuse.ch (Community API v1)")
            try:
                uh_res = await self._check_urlhaus_api(url)
                if uh_res:
                    matches.append(uh_res)
            except Exception as e:
                log.warning("URLhaus API check failed: %s", e)
        else:
            sources_checked.append("URLhaus (Unavailable - Legacy endpoint returned HTTP 410 Gone; Community API v1 requires ABUSE_CH_API_KEY)")

        # ── 3. Google Web Risk API (Successor to Deprecated Safe Browsing v4) ──
        if self.web_risk_api_key:
            sources_checked.append("Google Web Risk API")
            try:
                gwr_res = await self._check_google_web_risk(url)
                if gwr_res:
                    matches.append(gwr_res)
            except Exception as e:
                log.warning("Google Web Risk check failed: %s", e)
        else:
            sources_checked.append("Google Web Risk (Unconfigured - requires GOOGLE_WEB_RISK_API_KEY; GSB v4 deprecated)")

        # ── 4. VirusTotal Passive Domain Intelligence (Opt-In Only) ───────────
        virustotal_report: Dict[str, Any]
        if not include_virustotal:
            virustotal_report = {
                "status": "NOT_REQUESTED",
                "domain": hostname,
                "gui_url": f"https://www.virustotal.com/gui/domain/{hostname}" if hostname else None,
                "details": "VirusTotal lookup was not requested. Enable the VirusTotal opt-in to retrieve domain intelligence.",
            }
            sources_checked.append("VirusTotal (Not requested - user opt-in required)")
        else:
            vt_match, virustotal_report = await self._fetch_virustotal_domain_report(hostname)
            vt_status = virustotal_report.get("status")
            if vt_status == "NOT_CONFIGURED":
                sources_checked.append("VirusTotal (Unconfigured - requires VIRUSTOTAL_API_KEY; Public API strictly non-commercial)")
            elif vt_status in {"RATE_LIMITED", "AUTH_FAILED", "FORBIDDEN", "PROVIDER_ERROR", "TIMEOUT"}:
                sources_checked.append(f"VirusTotal (Unavailable - {vt_status})")
            else:
                sources_checked.append(f"VirusTotal ({self._get_virustotal_tier()} API - Passive Domain Query)")
            if vt_match:
                matches.append(vt_match)

        # ── Summarize Findings & Calibrate Risk ───────────────────────────────
        has_confirmed_threat = any(m.get("confirmed") for m in matches)
        has_exact_url_match = any(m.get("match_type") == "EXACT_URL" for m in matches)
        operational_sources = [
            s for s in sources_checked
            if "Unconfigured" not in s and "Unavailable" not in s and "Not requested" not in s
        ]

        if has_confirmed_threat:
            status = "CONFIRMED_MALICIOUS"
            risk_level = "CRITICAL" if has_exact_url_match else "HIGH"
            finding = f"Confirmed threat intelligence match from {len(matches)} source(s)."
        elif matches:
            status = "SUSPICIOUS_REPUTATION"
            risk_level = "MEDIUM"
            finding = f"Potential threat intelligence correlation detected ({len(matches)} match)."
        else:
            status = "NO_THREAT_INTEL_MATCH"
            risk_level = "NO_ISSUE_DETECTED"
            finding = f"No active matches found in {len(operational_sources)} operational threat feed(s)."

        coverage_disclaimer = (
            "Absence of threat feed matches does not guarantee safety. Certain commercial threat feeds "
            "(Google Web Risk, VirusTotal Enterprise) require dedicated API credentials to query in real-time."
        )

        return {
            "status": status,
            "risk_level": risk_level,
            "is_known_threat": has_confirmed_threat,
            "has_exact_url_match": has_exact_url_match,
            "finding": finding,
            "matches": matches,
            "virustotal_report": virustotal_report,
            "sources_checked": sources_checked,
            "operational_source_count": len(operational_sources),
            "total_configured_sources": len(sources_checked),
            "last_feed_refresh": last_feed_update,
            "coverage_disclaimer": coverage_disclaimer,
            "licensing_notice": "OpenPhish Community Feed is used strictly under academic/research terms. URLhaus requires abuse.ch Auth-Key. VirusTotal Public API is restricted to non-commercial evaluation (4 req/min)."
        }

    async def _check_google_web_risk(self, url: str) -> Optional[Dict[str, Any]]:
        """
        Queries official Google Web Risk API (commercial enterprise successor to deprecated GSB v4).
        """
        endpoint = "https://webrisk.googleapis.com/v1/uris:search"
        params = [
            ("key", self.web_risk_api_key),
            ("uri", url),
            ("threatTypes", "MALWARE"),
            ("threatTypes", "SOCIAL_ENGINEERING"),
            ("threatTypes", "UNWANTED_SOFTWARE")
        ]
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.get(endpoint, params=params)
            if resp.status_code == 200:
                data = resp.json()
                threat = data.get("threat")
                if threat and threat.get("threatTypes"):
                    detected_types = ", ".join(threat["threatTypes"])
                    return {
                        "source": "Google Web Risk API",
                        "match_type": "EXACT_URL",
                        "confirmed": True,
                        "threat_type": detected_types,
                        "feed_last_updated": datetime.now(timezone.utc).isoformat(),
                        "details": f"Target URL identified as {detected_types} by Google Web Risk."
                    }
            elif resp.status_code in [400, 403]:
                log.warning("Google Web Risk authorization error: HTTP %d", resp.status_code)
        return None

    async def _check_urlhaus_api(self, url: str) -> Optional[Dict[str, Any]]:
        """
        Queries modern URLhaus Community API v1 with registered Auth-Key.
        """
        endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
        headers = {"Auth-Key": self.abuse_ch_api_key}
        data = {"url": url}
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(endpoint, data=data, headers=headers)
            if resp.status_code == 200:
                res_json = resp.json()
                if res_json.get("query_status") == "ok":
                    url_status = res_json.get("url_status", "online")
                    threat = res_json.get("threat", "malware_url")
                    return {
                        "source": "URLhaus Abuse.ch (Community API v1)",
                        "match_type": "EXACT_URL",
                        "confirmed": True,
                        "threat_type": threat,
                        "feed_last_updated": datetime.now(timezone.utc).isoformat(),
                        "details": f"Confirmed malicious payload URL in URLhaus (Status: {url_status}, Threat: {threat})."
                    }
        return None

    async def _fetch_virustotal_domain_report(self, domain: str) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
        """
        Fetch structured VirusTotal v3 domain intelligence with 15-minute in-memory caching,
        Public API 4 req/min rate guard, controlled retry on transient timeouts, and full engine results.
        Never exposes VIRUSTOTAL_API_KEY in responses or logs.
        """
        normalized = _normalize_domain(domain)
        gui_url = f"https://www.virustotal.com/gui/domain/{normalized}" if normalized else None

        api_key = self._get_virustotal_api_key()
        if not api_key:
            return None, {
                "status": "NOT_CONFIGURED",
                "domain": normalized,
                "gui_url": gui_url,
                "details": "VIRUSTOTAL_API_KEY is not configured on the PhishSense AI service.",
            }

        if not _is_public_domain(normalized):
            return None, {
                "status": "PROVIDER_ERROR",
                "domain": normalized,
                "gui_url": gui_url,
                "details": "Only valid public domain names can be queried on VirusTotal.",
            }

        # 1. Check 15-minute in-memory cache
        now_mono = time.monotonic()
        cached_entry = self._vt_cache.get(normalized)
        if cached_entry is not None:
            cached_at, cached_report = cached_entry
            if (now_mono - cached_at) < VT_CACHE_TTL_SECONDS:
                report_copy = dict(cached_report)
                report_copy["cached"] = True
                return self._build_vt_match_from_report(report_copy), report_copy
            self._vt_cache.pop(normalized, None)

        # 2. Respect Public API 4 requests/minute limit
        tier = self._get_virustotal_tier()
        if tier == "PUBLIC":
            while self._vt_request_timestamps and (now_mono - self._vt_request_timestamps[0]) >= 60.0:
                self._vt_request_timestamps.popleft()
            if len(self._vt_request_timestamps) >= VT_PUBLIC_RPM_LIMIT:
                return None, {
                    "status": "RATE_LIMITED",
                    "domain": normalized,
                    "gui_url": gui_url,
                    "details": "VirusTotal Public API rate limit reached (4 requests/minute). Please wait before retrying.",
                }
            self._vt_request_timestamps.append(now_mono)

        endpoint = f"https://www.virustotal.com/api/v3/domains/{normalized}"
        headers = {"x-apikey": api_key}

        resp: Optional[httpx.Response] = None
        last_timeout = False

        # Controlled retry (max 2 attempts) only for transient timeouts/5xx; never retry 429/401/403/404.
        for attempt in range(2):
            try:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(endpoint, headers=headers)
                if resp.status_code in (502, 503, 504) and attempt == 0:
                    continue
                break
            except httpx.TimeoutException:
                last_timeout = True
                log.warning("VirusTotal lookup timed out for domain %s (attempt %d)", normalized, attempt + 1)
                if attempt == 0:
                    continue
            except Exception as exc:
                log.warning("VirusTotal request failed for domain %s: %s", normalized, type(exc).__name__)
                return None, {
                    "status": "PROVIDER_ERROR",
                    "domain": normalized,
                    "gui_url": gui_url,
                    "details": "VirusTotal lookup failed due to a network or client error.",
                }

        if resp is None:
            if last_timeout:
                return None, {
                    "status": "TIMEOUT",
                    "domain": normalized,
                    "gui_url": gui_url,
                    "details": "VirusTotal did not respond before the request timeout.",
                }
            return None, {
                "status": "PROVIDER_ERROR",
                "domain": normalized,
                "gui_url": gui_url,
                "details": "VirusTotal did not return a response.",
            }

        if resp.status_code == 404:
            return None, {
                "status": "NO_REPORT",
                "domain": normalized,
                "gui_url": gui_url,
                "details": "VirusTotal has no existing domain report for this domain. Missing report does not mean safe.",
            }
        if resp.status_code == 429:
            log.warning("VirusTotal API rate limit reached (HTTP 429 Too Many Requests - %s tier)", tier)
            return None, {
                "status": "RATE_LIMITED",
                "domain": normalized,
                "gui_url": gui_url,
                "details": "VirusTotal returned HTTP 429 (rate limit exceeded). Please retry later.",
            }
        if resp.status_code == 401:
            log.warning("VirusTotal API authentication error (HTTP 401)")
            return None, {
                "status": "AUTH_FAILED",
                "domain": normalized,
                "gui_url": gui_url,
                "details": "VirusTotal rejected the configured API key (HTTP 401).",
            }
        if resp.status_code == 403:
            log.warning("VirusTotal API forbidden error (HTTP 403)")
            return None, {
                "status": "FORBIDDEN",
                "domain": normalized,
                "gui_url": gui_url,
                "details": "VirusTotal denied access to this endpoint (HTTP 403).",
            }
        if resp.status_code != 200:
            log.warning("VirusTotal API returned HTTP %d", resp.status_code)
            return None, {
                "status": "PROVIDER_ERROR",
                "domain": normalized,
                "gui_url": gui_url,
                "http_status": resp.status_code,
                "details": f"VirusTotal returned unexpected HTTP {resp.status_code}.",
            }

        # Parse 200 OK JSON safely
        try:
            payload = resp.json()
            if not isinstance(payload, dict):
                raise ValueError("Top-level payload is not a JSON object")
            data_obj = payload.get("data")
            if not isinstance(data_obj, dict):
                raise ValueError("Missing data object")
            attrs = data_obj.get("attributes")
            if not isinstance(attrs, dict):
                raise ValueError("Missing attributes object")
        except Exception:
            log.warning("Malformed VirusTotal JSON response for domain %s", normalized)
            return None, {
                "status": "PROVIDER_ERROR",
                "domain": normalized,
                "gui_url": gui_url,
                "details": "VirusTotal returned a malformed or unreadable response.",
            }

        stats = attrs.get("last_analysis_stats")
        if not isinstance(stats, dict):
            stats = {}

        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        timeout_count = int(stats.get("timeout", 0) or 0)

        raw_results = attrs.get("last_analysis_results")
        engine_results: List[Dict[str, Any]] = []
        if isinstance(raw_results, dict):
            for engine_name, info in raw_results.items():
                if not isinstance(info, dict):
                    continue
                category = str(info.get("category") or "undetected").lower()
                engine_results.append({
                    "engine_name": engine_name,
                    "category": category,
                    "result": info.get("result"),
                    "method": info.get("method"),
                    "engine_version": info.get("engine_version"),
                })

        engine_results.sort(
            key=lambda item: (VT_CATEGORY_ORDER.get(item["category"], 99), item["engine_name"].lower())
        )

        total_engines = len(engine_results) if engine_results else (
            malicious + suspicious + harmless + undetected + timeout_count
        )

        raw_votes = attrs.get("total_votes")
        total_votes = None
        if isinstance(raw_votes, dict):
            total_votes = {
                "harmless": int(raw_votes.get("harmless", 0) or 0),
                "malicious": int(raw_votes.get("malicious", 0) or 0),
            }

        raw_categories = attrs.get("categories")
        categories = raw_categories if isinstance(raw_categories, dict) else {}

        reputation = attrs.get("reputation")
        if reputation is not None:
            try:
                reputation = int(reputation)
            except (TypeError, ValueError):
                reputation = None

        last_analysis_date = _format_vt_timestamp(attrs.get("last_analysis_date"))
        creation_date = _format_vt_timestamp(attrs.get("creation_date"))

        report: Dict[str, Any] = {
            "status": "SUCCESS",
            "domain": normalized,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "timeout": timeout_count,
            "total_engines": total_engines,
            "last_analysis_date": last_analysis_date,
            "reputation": reputation,
            "total_votes": total_votes,
            "categories": categories,
            "creation_date": creation_date,
            "engine_results": engine_results,
            "gui_url": gui_url,
            "cached": False,
            "details": (
                f"Retrieved latest VirusTotal domain report ({total_engines} engines: "
                f"{malicious} malicious, {suspicious} suspicious, {harmless} harmless, {undetected} undetected)."
            ),
        }

        self._vt_cache[normalized] = (time.monotonic(), dict(report))
        return self._build_vt_match_from_report(report), report

    async def lookup_virustotal_domain(self, domain_or_url: str) -> Dict[str, Any]:
        """
        Standalone VirusTotal domain intelligence lookup reusing the existing
        cache, rate-limit guard, and structured report parser.
        """
        normalized = _normalize_domain(domain_or_url)
        if not _is_public_domain(normalized):
            return {
                "status": "INVALID_DOMAIN",
                "domain": normalized,
                "details": "Please enter a valid public domain name (e.g., example.com). Localhost and private IP addresses are not allowed.",
            }
        _, report = await self._fetch_virustotal_domain_report(normalized)
        return report

    async def _check_virustotal_passive(self, domain: str) -> Optional[Dict[str, Any]]:
        """
        Passive domain lookup via VirusTotal v3 API (retained for direct callers).
        """
        match, _ = await self._fetch_virustotal_domain_report(domain)
        return match


threat_reputation_engine = ThreatReputationEngine()
