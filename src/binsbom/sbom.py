"""CycloneDX 1.6 output: one file component per ELF, the libraries found in
it nested inside, evidence (technique, confidence, offset) per library, and a
VEX analysis per vulnerability."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from .pipeline import SBOM, confidence

_STATE = {"affected": "in_triage", "affected_unverified": "in_triage",
          "uncertain": "in_triage", "not_affected": "not_affected"}


def _occurrence(p) -> dict:
    occ = {"location": p.location}
    off = next((e.offset for e in p.evidence if e.offset is not None), None)
    if off is not None:
        occ["offset"] = off
    return occ


def _component(p) -> dict:
    c = {"type": "application" if p.kind == "application" else "library",
         "bom-ref": p.ref, "name": p.name}
    if len(p.versions) == 1:
        c["version"] = p.versions[0]
    if p.purl:
        c["purl"] = p.purl
    if p.cpe:
        c["cpe"] = p.cpe
    c["evidence"] = {
        "identity": [{
            "field": "version" if p.versions else "name",
            "confidence": confidence(p),
            "methods": [{"technique": e.technique, "confidence": e.confidence,
                         "value": f"{e.cataloger}: {e.detail}"} for e in p.evidence],
        }],
        "occurrences": [_occurrence(p)],
    }
    props = [{"name": "binsbom:found_by", "value": ",".join(p.found_by)},
             {"name": "binsbom:candidate_versions", "value": ",".join(p.versions)}]
    ident = p.metadata.get("identification")
    if ident is not None and ident.profile:
        props.append({"name": "binsbom:build_profile", "value": ident.profile})
    for note in p.metadata.get("notes", []):
        props.append({"name": "binsbom:note", "value": note})
    if "version_conflict" in p.metadata:
        props.append({"name": "binsbom:version_conflict", "value": str(p.metadata["version_conflict"])})
    c["properties"] = props
    return c


def document(sbom: SBOM) -> dict:
    by_file: dict[str, list] = {}
    apps = {}
    os_comps = []
    for p in sbom.packages:
        if p.kind == "os-package":
            c = _component(p)
            c["purl"] = p.purl
            c["version"] = p.metadata["release"]
            os_comps.append(c)
        elif p.kind == "application":
            apps[p.location] = p
        else:
            by_file.setdefault(p.location, []).append(p)
    comps = []
    for path, meta in sorted(sbom.files.items()):
        libs = by_file.get(path, [])
        fc = {"type": "file", "bom-ref": path, "name": path,
              "hashes": [{"alg": "SHA-256", "content": meta["sha256"]}],
              "properties": [{"name": "binsbom:linkage", "value": meta.get("linkage", "unknown")}]}
        if path in apps:
            fc["components"] = [_component(apps[path])]
        if libs:
            fc.setdefault("components", []).extend(_component(p) for p in libs)
        comps.append(fc)
    comps += os_comps
    deps: dict[str, list] = {}
    for r in sbom.relationships:
        if r.type == "dependency-of":
            deps.setdefault(r.target, []).append(r.source)
    vulns = []
    for ref, vs in sbom.vulnerabilities.items():
        for v in vs:
            analysis = {"state": _STATE[v.state], "detail": f"{v.state}: {v.detail}"}
            if v.state == "not_affected":
                analysis["justification"] = v.reason
            vulns.append({"id": v.cve, "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{v.cve}"},
                          "affects": [{"ref": ref}], "analysis": analysis})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "binsbom"}]},
                     "component": {"type": "file", "name": sbom.source}},
        "components": comps,
        "dependencies": [{"ref": k, "dependsOn": sorted(v)} for k, v in sorted(deps.items())],
        "vulnerabilities": vulns,
    }


def table(sbom: SBOM) -> str:
    """Human-readable summary, like `syft -o table`."""
    rows = [("FILE", "NAME", "VERSION", "FOUND BY", "CONF")]
    for p in sorted(sbom.packages, key=lambda p: (p.location, p.name)):
        rows.append((p.location, p.name, ",".join(p.versions) or "?",
                     ",".join(f.replace("-cataloger", "") for f in p.found_by), f"{confidence(p):.2f}"))
    w = [max(len(r[i]) for r in rows) for i in range(5)]
    out = ["  ".join(c.ljust(w[i]) for i, c in enumerate(r)) for r in rows]
    vul = [(ref.split("#")[1], v.cve, v.state, v.reason) for ref, vs in sbom.vulnerabilities.items() for v in vs]
    if vul:
        out += ["", "VULNERABILITIES"] + [f"  {f}  {c}  {s} ({r})" for f, c, s, r in sorted(vul)]
    return "\n".join(out)
