"""Artifact SBOM = Syft's CycloneDX + binsbom presence components.

Writes two files:
  artifact.cdx.json        everything (for drift and for people)
  artifact.grype.cdx.json  only what may be matched by version: components
                           whose version comes from the package catalogers.
                           binsbom presence components and cryptographic
                           assets are left out, so no CVE is ever attached to
                           a guessed version.
"""
from __future__ import annotations

import json
import uuid
from copy import deepcopy

from .presence import ORIGIN, ORIGIN_PROP


def prop(c: dict, name: str) -> str | None:
    return next((p.get("value") for p in c.get("properties", []) if p.get("name") == name), None)


def locations(c: dict) -> set[str]:
    """Paths Syft (or binsbom) recorded for a component."""
    out = {o.get("location") for o in c.get("evidence", {}).get("occurrences", []) if o.get("location")}
    out |= {p["value"] for p in c.get("properties", [])
            if p.get("name", "").startswith("syft:location:") and p["name"].endswith(":path")}
    return out


def is_presence(c: dict) -> bool:
    return prop(c, ORIGIN_PROP) == ORIGIN


# Syft catalogers whose version is read from bytes of a binary (version strings),
# not from package metadata, a lockfile or build metadata. Grype may still match
# them, but the gate does not block on them (see gate.py).
HEURISTIC_CATALOGERS = {"binary-classifier-cataloger"}
PROVENANCE_PROP = "devsecops:version_provenance"


def provenance(c: dict) -> str:
    if is_presence(c):
        return "none"
    raw = prop(c, "syft:package:foundBy")
    if not raw:
        return "unknown"            # no cataloger recorded: not trusted to gate
    return "binary-heuristic" if set(raw.split(",")) & HEURISTIC_CATALOGERS else "package-metadata"


def grype_eligible(c: dict) -> bool:
    if is_presence(c) or c.get("type") == "cryptographic-asset":
        return False
    return bool(c.get("version"))


def merge(syft_doc: dict, presence: dict) -> tuple[dict, dict, dict]:
    doc = deepcopy(syft_doc)
    comps = doc.setdefault("components", [])
    known = {(c.get("name", "").lower(), loc) for c in comps for loc in locations(c)}
    for c in comps:
        if c.get("version") and not is_presence(c):
            c.setdefault("properties", []).append({"name": PROVENANCE_PROP, "value": provenance(c)})
    added = skipped = 0
    for pc in presence.get("components", []):
        loc = pc["evidence"]["occurrences"][0]["location"]
        if (pc["name"].lower(), loc) in known:
            skipped += 1        # Syft already reports this library at this file
            continue
        comps.append(pc)
        added += 1
    tools = doc.setdefault("metadata", {}).setdefault("tools", {})
    if isinstance(tools, dict):
        tools.setdefault("components", []).append({"type": "application", "name": "binsbom (presence only)"})
    doc["serialNumber"] = f"urn:uuid:{uuid.uuid4()}"

    grype = deepcopy(doc)
    grype["components"] = [c for c in grype["components"] if grype_eligible(c)]
    keep = {c.get("bom-ref") for c in grype["components"]}
    grype["dependencies"] = [d for d in grype.get("dependencies", []) if d.get("ref") in keep]
    for d in grype["dependencies"]:
        d["dependsOn"] = [r for r in d.get("dependsOn", []) if r in keep]
    stats = {"syft_components": len(syft_doc.get("components", [])), "presence_added": added,
             "presence_already_in_syft": skipped,
             "elf_files_scanned": presence.get("elf_files_scanned"),
             "grype_components": len(grype["components"])}
    return doc, grype, stats


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="devsecops.merge")
    ap.add_argument("syft"); ap.add_argument("presence")
    ap.add_argument("--out", required=True); ap.add_argument("--grype-out", required=True)
    a = ap.parse_args(argv)
    doc, grype, stats = merge(json.load(open(a.syft)), json.load(open(a.presence)))
    json.dump(doc, open(a.out, "w"), indent=2)
    json.dump(grype, open(a.grype_out, "w"), indent=2)
    print(json.dumps(stats))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
