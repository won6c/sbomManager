import os
import requests
import time
import json
import logging
from typing import List, Optional, Dict, Any
from requests.adapters import HTTPAdapter
from urllib3.util import Retry
from dotenv import load_dotenv
from core.models import Component, Vulnerability
from core.storage import CVEStorage

load_dotenv()

logger = logging.getLogger(__name__)

class NvdCveProviderPlugin:
    """
    Real-world plugin for fetching live CVE data from the NVD API (v2.0) with SQLite caching.
    """
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("NVD_API_KEY")
        self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        
        if self.api_key:
            logger.info("NVD Provider initialized with API Key (Higher rate limits).")
            self.request_delay = 0.65 
        else:
            logger.info("NVD Provider initialized WITHOUT API Key (Rate limited to 5 req / 30s).")
            self.request_delay = 6.1 
        
        # Setup SQLite Storage instead of file cache
        self.storage = CVEStorage()
        
        # Setup HTTP session with retry logic
        self.session = requests.Session()
        retries = Retry(
            total=5,
            backoff_factor=2,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET"]
        )
        self.session.mount("https://", HTTPAdapter(max_retries=retries))
        
        self.last_request_time = 0.0

    def _get_headers(self) -> Dict[str, str]:
        headers = {}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def _wait_for_rate_limit(self):
        elapsed = time.time() - self.last_request_time
        if elapsed < self.request_delay:
            time.sleep(self.request_delay - elapsed)
        self.last_request_time = time.time()

    # Bump when the cached record format changes, so stale entries
    # (e.g. ones written before cvss_score was stored) are not reused.
    CACHE_NAMESPACE = "nvd-v2"

    @staticmethod
    def _vendor_product(cpe: str) -> Optional[tuple]:
        parts = cpe.split(":")
        if len(parts) < 5 or parts[0] != "cpe":
            return None
        return parts[3].lower(), parts[4].lower()

    @classmethod
    def _is_vulnerable_for(cls, cve: Dict[str, Any], cpe: str) -> bool:
        """
        True if the CVE marks this vendor:product itself as vulnerable.

        NVD configurations also list platforms with "vulnerable": false
        (e.g. "postgresql-ocaml runs on postgresql"). A cpeName query
        returns those CVEs as well, so they must be filtered out.
        """
        target = cls._vendor_product(cpe)
        configurations = cve.get("configurations")
        if not target or not configurations:
            # Nothing to check against: keep the CVE rather than hide it.
            return True
        for config in configurations:
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if not match.get("vulnerable"):
                        continue
                    if cls._vendor_product(match.get("criteria", "")) == target:
                        return True
        return False

    @staticmethod
    def _extract_cvss(metrics: Dict[str, Any]) -> tuple:
        """Return (base_score, severity) preferring CVSS v3.1 > v3.0 > v2."""
        for key in ("cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key) or []
            if entries:
                data = entries[0].get("cvssData", {})
                score = data.get("baseScore")
                severity = (data.get("baseSeverity") or "UNKNOWN").upper()
                return score, severity
        entries = metrics.get("cvssMetricV2") or []
        if entries:
            score = entries[0].get("cvssData", {}).get("baseScore")
            if isinstance(score, (int, float)):
                severity = "HIGH" if score >= 7.0 else "MEDIUM" if score >= 4.0 else "LOW"
                return score, severity
        return None, "UNKNOWN"

    def execute(self, component: Component) -> List[Vulnerability]:
        """
        Queries the NVD API for vulnerabilities in which the component's CPE
        is itself vulnerable (not merely the platform), with SQLite caching.
        """
        if not component.cpe:
            logger.warning(f"Component {component.name} has no CPE. Cannot query NVD.")
            return []

        cache_key = f"{self.CACHE_NAMESPACE}:{component.cpe}"
        cached_data = self.storage.get(cache_key)
        if cached_data is not None:
            return [Vulnerability(**vuln) for vuln in cached_data]

        self._wait_for_rate_limit()
        try:
            # isVulnerable: only CVEs where this CPE is flagged vulnerable.
            # Verified against the live API (2026-12-14): postgresql 9.6.0
            # goes from 35 to 33 results; the two removed CVEs are for
            # postgresql-ocaml and PL/php, where postgresql is the platform.
            params = {"cpeName": component.cpe, "isVulnerable": ""}
            response = self.session.get(
                self.base_url,
                params=params,
                headers=self._get_headers(),
                timeout=15
            )

            if response.status_code == 404:
                self.storage.set(cache_key, [])
                return []

            response.raise_for_status()
            data = response.json()

            vulnerabilities_raw = []
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                # Second line of defence, and it keeps the cache honest if
                # the API ever ignores isVulnerable.
                if not self._is_vulnerable_for(cve, component.cpe):
                    continue

                descriptions = cve.get("descriptions", [])
                description = next(
                    (d.get("value") for d in descriptions if d.get("lang") == "en"),
                    "No description available."
                )
                score, severity = self._extract_cvss(cve.get("metrics", {}))

                vulnerabilities_raw.append({
                    "cve_id": cve.get("id"),
                    "severity": severity,
                    "cvss_score": score,
                    "description": description,
                    "affected_versions": [component.version] if component.version else []
                })

            self.storage.set(cache_key, vulnerabilities_raw)
            return [Vulnerability(**v) for v in vulnerabilities_raw]

        except requests.exceptions.RequestException as e:
            logger.error(f"Error querying NVD API for {component.cpe}: {e}")
            return []
        except Exception as e:
            logger.error(f"Unexpected error in NVD provider: {e}")
            return []
