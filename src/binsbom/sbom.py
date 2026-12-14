"""CycloneDX 1.6 output with VEX analysis per vulnerability."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone

from .identify import Identification, Verdict

_STATE = {  # our verdict -> CycloneDX analysis.state
    "affected": "in_triage",
    "affected_unverified": "in_triage",
    "uncertain": "in_triage",
    "not_affected": "not_affected",
}


def document(path: str, results: list[tuple[Identification, list[Verdict]], ],
             cve_prefix: dict[str, str]) -> dict:
    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    comps, vulns = [], []
    for ident, vs in results:
        ref = f"{ident.library}@{'|'.join(ident.versions)}"
        comp = {
            "type": "library", "bom-ref": ref, "name": ident.library,
            "properties": [
                {"name": "binsbom:method", "value": ident.method},
                {"name": "binsbom:candidate_versions", "value": ",".join(ident.versions)},
                {"name": "binsbom:matched_functions", "value": str(len(ident.matched))},
            ],
        }
        if ident.profile:
            comp["properties"].append({"name": "binsbom:build_profile", "value": ident.profile})
        if len(ident.versions) == 1:
            comp["version"] = ident.versions[0]
            comp["cpe"] = f"{cve_prefix[ident.library]}:{ident.versions[0]}:*:*:*:*:*:*:*"
        comps.append(comp)
        for v in vs:
            analysis = {"state": _STATE[v.state], "detail": f"{v.state}: {v.detail}"}
            if v.state == "not_affected":
                analysis["justification"] = "code_not_present"
            vulns.append({
                "id": v.cve, "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{v.cve}"},
                "affects": [{"ref": ref}], "analysis": analysis,
            })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "binsbom"}]},
            "component": {"type": "file", "name": path.rsplit("/", 1)[-1],
                          "hashes": [{"alg": "SHA-256", "content": sha}]},
        },
        "components": comps, "vulnerabilities": vulns,
    }
