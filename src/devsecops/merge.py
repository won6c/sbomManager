"""Artifact SBOM = Syft's CycloneDX + binsbom presence components.

Writes two files:
  artifact.cdx.json        everything (for drift and for people)
  artifact.grype.cdx.json  only what may be matched by version: components
                           whose version comes from the package catalogers,
                           and self-reported build records (buildinfo.py; the
                           gate only warns on those).
                           binsbom presence components and cryptographic
                           assets are left out, so no CVE is ever attached to
                           a guessed version.
"""
from __future__ import annotations

import json
import uuid
from copy import deepcopy
from pathlib import Path

from .labels import ORIGIN, ORIGIN_PROP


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


SOURCE_TO_PRESENCE = Path(__file__).with_name("source_to_presence.json")


def corroborate(comps: list[dict], table: dict) -> int:
    """Mark a presence finding as corroborated by a build record of the same file, only for pairs listed
    in the pre-registered table (Debian source package -> presence library name). Never a name join:
    both components stay, the presence one only gets a property."""
    by_loc: dict = {}
    for c in comps:
        if prop(c, ORIGIN_PROP) == "build-record":
            lib = table.get(c.get("name"))
            for loc in locations(c):
                if lib:
                    by_loc.setdefault((lib, loc), []).append(c["bom-ref"])
    n = 0
    for c in comps:
        if is_presence(c):
            refs = sorted({r for loc in locations(c) for r in by_loc.get((c.get("name"), loc), [])})
            if refs:
                c.setdefault("properties", []).append({"name": "devsecops:corroborated_by", "value": ",".join(refs)})
                n += 1
    return n


def _strip_own_properties(comps: list[dict]) -> int:
    """Syft's document must not carry this pipeline's labels (provenance, origin, ...): they are derived
    here, never trusted from input. Returns how many were dropped."""
    n = 0
    stack = list(comps)
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))
        props = c.get("properties", [])
        keep = [p for p in props if not str(p.get("name", "")).startswith("devsecops:")]
        n += len(props) - len(keep)
        if props:
            c["properties"] = keep
    return n


def _build_component(bc: dict) -> dict:
    """A build-record component as made by buildinfo.py, with origin and provenance set here (not taken from
    the input file): it can only ever be review-only."""
    from .buildinfo import ORIGIN as B_ORIGIN, PROVENANCE as B_PROV
    c = deepcopy(bc)
    props = [p for p in c.get("properties", []) if p.get("name") not in (ORIGIN_PROP, PROVENANCE_PROP)]
    c["properties"] = [{"name": ORIGIN_PROP, "value": B_ORIGIN}, {"name": PROVENANCE_PROP, "value": B_PROV}, *props]
    return c


def merge(syft_doc: dict, presence: dict, build: dict | None = None) -> tuple[dict, dict, dict]:
    doc = deepcopy(syft_doc)
    comps = doc.setdefault("components", [])
    spoofed = _strip_own_properties(comps)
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
    build_added = 0
    for bc in (build or {}).get("components", []):
        comps.append(_build_component(bc))
        build_added += 1
    corroborated = corroborate(comps, json.loads(SOURCE_TO_PRESENCE.read_text())) if build_added else 0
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
             "build_record_components": build_added, "devsecops_properties_dropped_from_syft": spoofed, "presence_corroborated_by_build_record": corroborated,
             "elf_files_scanned": presence.get("elf_files_scanned"),
             "grype_components": len(grype["components"])}
    return doc, grype, stats


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="devsecops.merge")
    ap.add_argument("syft"); ap.add_argument("presence")
    ap.add_argument("--build", help="buildinfo.py output (self-reported build records, review-only)")
    ap.add_argument("--out", required=True); ap.add_argument("--grype-out", required=True)
    a = ap.parse_args(argv)
    doc, grype, stats = merge(json.load(open(a.syft)), json.load(open(a.presence)),
                              json.load(open(a.build)) if a.build else None)
    json.dump(doc, open(a.out, "w"), indent=2)
    json.dump(grype, open(a.grype_out, "w"), indent=2)
    print(json.dumps(stats))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
