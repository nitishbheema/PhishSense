"""Optional third-party website scanner integrations for PhishSense.

Only urlscan.io has an automated integration in this module. Submission is
opt-in and requests PRIVATE visibility. The adapter never downgrades a scan
to public/unlisted if the account rejects private visibility.

VirusTotal and Google Web Risk are already integrated by threat_reputation.py.
Sucuri SiteCheck and Cisco Talos are exposed as manual lookup links because
Sucuri's automated Scanning API is a paid feature and Talos prohibits scraping
of Reputation Center data.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import parse_qsl, quote, urlsplit

import httpx

log = logging.getLogger("phishsense-external-scanners")

URLSCAN_SUBMIT_ENDPOINT = "https://urlscan.io/api/v1/scan"
URLSCAN_RESULT_ENDPOINT = "https://urlscan.io/api/v1/result/{scan_id}/"


def _validate_url_syntax(url: str) -> str:
    """Accept only absolute HTTP(S) URLs without embedded credentials."""
    candidate = (url or "").strip()
    parsed = urlsplit(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only absolute HTTP or HTTPS URLs can be submitted to urlscan.io.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded usernames or passwords cannot be submitted.")

    sensitive_keys = {"token", "access_token", "auth", "authorization", "password", "passwd", "secret", "api_key", "apikey", "key", "otp", "session", "sessionid", "reset", "code"}
    if any(key.lower() in sensitive_keys for key, _ in parse_qsl(parsed.query, keep_blank_values=True)):
        raise ValueError("URLs containing sensitive query parameters cannot be sent to an external scanner.")

    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".localhost", ".local", ".internal", ".test")):
        raise ValueError("Private or local hostnames cannot be submitted to an external scanner.")

    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            raise ValueError("Private, loopback, link-local, or reserved IP targets cannot be submitted.")
    except ValueError as exc:
        # Re-raise our explicit rejection; non-IP hostnames continue to DNS validation.
        if "cannot be submitted" in str(exc):
            raise

    return candidate


async def _host_resolves_only_to_public_ips(host: str) -> bool:
    """Fail closed if DNS fails or any resolved address is non-global."""
    try:
        loop = asyncio.get_running_loop()
        records = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout=3.0
        )
        addresses = {record[4][0] for record in records if record and record[4]}
        return bool(addresses) and all(ipaddress.ip_address(ip).is_global for ip in addresses)
    except Exception:
        return False


class UrlscanProvider:
    def __init__(self) -> None:
        self.timeout_seconds = 9.0

    async def submit_scan(self, url: str) -> Dict[str, Any]:
        """Submit a user-consented URL to urlscan.io with PRIVATE visibility."""
        api_key = os.getenv("URLSCAN_API_KEY", "").strip()
        if not api_key:
            return {
                "provider": "urlscan.io",
                "status": "NOT_CONFIGURED",
                "details": "URLSCAN_API_KEY is not configured on the PhishSense AI service.",
            }

        try:
            safe_url = _validate_url_syntax(url)
            parsed = urlsplit(safe_url)
            host = parsed.hostname.encode("idna").decode("ascii").lower()
            if not await _host_resolves_only_to_public_ips(host):
                return {
                    "provider": "urlscan.io",
                    "status": "BLOCKED_NON_PUBLIC_TARGET",
                    "details": "The hostname did not resolve exclusively to public IP addresses.",
                }

            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                response = await client.post(
                    URLSCAN_SUBMIT_ENDPOINT,
                    headers={"API-Key": api_key, "Content-Type": "application/json"},
                    json={
                        "url": safe_url,
                        "visibility": "private",
                        "tags": ["phishsense", "website-audit"],
                    },
                )

            if response.status_code == 401:
                return {"provider": "urlscan.io", "status": "AUTH_FAILED", "details": "urlscan.io rejected the API key."}
            if response.status_code == 403:
                return {
                    "provider": "urlscan.io",
                    "status": "PRIVATE_SUBMISSION_REJECTED",
                    "visibility": "private",
                    "details": (
                        "urlscan.io rejected the private scan request. Check account permissions. "
                        "PhishSense did not retry using public or unlisted visibility."
                    ),
                }
            if response.status_code == 400:
                return {"provider": "urlscan.io", "status": "SUBMISSION_REJECTED", "details": "urlscan.io rejected the submitted request."}
            if response.status_code == 429:
                return {"provider": "urlscan.io", "status": "RATE_LIMITED", "details": "urlscan.io rate limit reached."}
            response.raise_for_status()
            payload = response.json()
            scan_id = payload.get("uuid")
            if not scan_id:
                return {"provider": "urlscan.io", "status": "INVALID_RESPONSE", "details": "The provider did not return a scan UUID."}

            return {
                "provider": "urlscan.io",
                "status": "SUBMITTED",
                "scan_id": scan_id,
                "visibility": "private",
                "result_url": payload.get("result") or f"https://urlscan.io/result/{scan_id}/",
                "submitted_at": datetime.now(timezone.utc).isoformat(),
                "details": "Private browser-based scan submitted. Results may take 30 seconds or longer to become available.",
            }
        except ValueError as exc:
            return {"provider": "urlscan.io", "status": "REJECTED", "details": str(exc)}
        except httpx.TimeoutException:
            log.warning("urlscan.io submission timed out")
            return {"provider": "urlscan.io", "status": "TIMEOUT", "details": "urlscan.io did not respond before the timeout."}
        except httpx.HTTPStatusError as exc:
            log.warning("urlscan.io returned HTTP %s", exc.response.status_code)
            return {"provider": "urlscan.io", "status": "PROVIDER_ERROR", "details": f"urlscan.io returned HTTP {exc.response.status_code}."}
        except Exception:
            log.exception("Unexpected urlscan.io integration error")
            return {"provider": "urlscan.io", "status": "ERROR", "details": "Unexpected urlscan.io integration failure."}

    async def get_result(self, scan_id: str) -> Dict[str, Any]:
        """Fetch a previously submitted scan result; useful for a later refresh."""
        api_key = os.getenv("URLSCAN_API_KEY", "").strip()
        if not api_key:
            return {"provider": "urlscan.io", "status": "NOT_CONFIGURED"}
        if not scan_id or len(scan_id) > 64 or any(ch not in "0123456789abcdef-" for ch in scan_id.lower()):
            return {"provider": "urlscan.io", "status": "INVALID_SCAN_ID"}

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                response = await client.get(
                    URLSCAN_RESULT_ENDPOINT.format(scan_id=scan_id),
                    headers={"API-Key": api_key},
                )
            if response.status_code == 404:
                return {"provider": "urlscan.io", "status": "PROCESSING", "scan_id": scan_id}
            if response.status_code == 410:
                return {"provider": "urlscan.io", "status": "RESULT_EXPIRED", "scan_id": scan_id}
            if response.status_code == 429:
                return {"provider": "urlscan.io", "status": "RATE_LIMITED", "scan_id": scan_id}
            response.raise_for_status()
            data = response.json()
            verdicts = data.get("verdicts", {}) or {}
            overall = verdicts.get("overall", {}) or {}
            urlscan_verdict = verdicts.get("urlscan", {}) or {}
            lists = data.get("lists", {}) or {}
            page = data.get("page", {}) or {}

            return {
                "provider": "urlscan.io",
                "status": "COMPLETED",
                "scan_id": scan_id,
                "result_url": f"https://urlscan.io/result/{scan_id}/",
                "malicious": bool(overall.get("malicious") or urlscan_verdict.get("malicious")),
                "overall_score": overall.get("score"),
                "page_title": page.get("title"),
                "page_domain": page.get("domain"),
                "page_ip": page.get("ip"),
                "contacted_domain_count": len(lists.get("domains", []) or []),
                "contacted_ip_count": len(lists.get("ips", []) or []),
                "request_count": len((data.get("data", {}) or {}).get("requests", []) or []),
                "screenshot_url": f"https://urlscan.io/screenshots/{scan_id}.png",
            }
        except httpx.TimeoutException:
            return {"provider": "urlscan.io", "status": "TIMEOUT", "scan_id": scan_id}
        except httpx.HTTPStatusError as exc:
            return {"provider": "urlscan.io", "status": "PROVIDER_ERROR", "http_status": exc.response.status_code, "scan_id": scan_id}
        except Exception:
            log.exception("Unexpected urlscan.io result lookup error")
            return {"provider": "urlscan.io", "status": "ERROR", "scan_id": scan_id}


def build_manual_provider_links(domain: str) -> List[Dict[str, str]]:
    """Create safe manual lookup links; no result is implied by opening a link."""
    host = (domain or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789.-:" for ch in host):
        return []
    encoded_host = quote(host, safe="")
    return [
        {
            "provider": "VirusTotal",
            "status": "MANUAL_LOOKUP",
            "url": f"https://www.virustotal.com/gui/domain/{encoded_host}",
            "note": "Open the domain reputation page and review current and historical detections.",
        },
        {
            "provider": "Google Safe Browsing Transparency Report",
            "status": "MANUAL_LOOKUP",
            "url": f"https://transparencyreport.google.com/safe-browsing/search?url={quote('https://' + host, safe='')}",
            "note": "Check Google's current unsafe-site classification for this domain.",
        },
        {
            "provider": "Sucuri SiteCheck",
            "status": "MANUAL_LOOKUP",
            "url": "https://sitecheck.sucuri.net/",
            "note": "Enter the domain manually. The public SiteCheck page is available; automated Sucuri scanning API access is paid.",
        },
        {
            "provider": "Cisco Talos Reputation Center",
            "status": "MANUAL_LOOKUP",
            "url": f"https://talosintelligence.com/reputation_center/lookup?search={encoded_host}",
            "note": "Manual lookup only. PhishSense does not scrape Talos reputation data.",
        },
        {
            "provider": "urlscan.io Historical Search",
            "status": "MANUAL_LOOKUP",
            "url": f"https://urlscan.io/search/#domain:{encoded_host}",
            "note": "Search publicly available historical scans for this domain.",
        },
    ]


urlscan_scanner = UrlscanProvider()
