import asyncio
import aiohttp
from typing import List, Optional, Dict, Any
from loguru import logger

from core.cvss import score_and_severity, severity_from_score

class OSVCVEProvider:
    """
    OSV (Open Source Vulnerabilities) API Provider.
    Provides vulnerability data for open-source packages using PURL.
    """
    OSV_API_URL = "https://api.osv.dev/v1/query"

    async def fetch_vulnerabilities(self, purl: str) -> List[Dict[str, Any]]:
        """
        Query OSV API for vulnerabilities matching the given PURL.
        """
        if not purl:
            return []

        payload = {"package": {"purl": purl}}
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(self.OSV_API_URL, json=payload) as response:
                    if response.status != 200:
                        logger.error(f"OSV API error: {response.status} for {purl}")
                        return []

                    data = await response.json()
                    vulns_data = data.get("vulns", [])
                    return self._map_osv_to_model(vulns_data)
        except Exception as e:
            logger.exception(f"Failed to fetch vulnerabilities from OSV for {purl}: {e}")
            return []

    def _map_osv_to_model(self, vulns_data: List[dict]) -> List[Dict[str, Any]]:
        """
        Maps OSV API response to internal vulnerability format.
        """
        results = []
        for v in vulns_data:
            cve_id = v.get("id", "UNKNOWN")
            
            # OSV gives severity as a CVSS vector string, not a number, so
            # float() always failed and every score became 0.0. Compute the
            # base score from the vector; unsupported versions stay None.
            cvss_score = None
            severity_label = "UNKNOWN"
            for severity in v.get("severity", []):
                score, label = score_and_severity(severity.get("score", ""))
                if score is not None:
                    cvss_score, severity_label = score, label
                    break

            affected_ranges = []
            for affected in v.get("affected", []):
                events = affected.get("ranges", [])
                for event in events:
                    type_ = event.get("type")
                    value = event.get("value")
                    if type_ and value:
                        affected_ranges.append(f"{type_}: {value}")
            
            fixed_in = None
            for affected in v.get("affected", []):
                for event in affected.get("ranges", []):
                    if event.get("type") == "fixed":
                        fixed_in = event.get("value")
                        break
            
            results.append({
                "cve_id": cve_id,
                "cvss_score": cvss_score,
                "severity": severity_label,
                "description": v.get("details", "No description available."),
                "affected_versions": affected_ranges,
                "fixed_in": fixed_in
            })
        return results

    def _score_to_severity(self, score: Optional[float]) -> str:
        return severity_from_score(score)
