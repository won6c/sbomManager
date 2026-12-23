"""Artifact SBOM = Syft's CycloneDX + binsbom presence components (+ open-world presence, if run).

Writes two files:
  artifact.cdx.json        everything (for drift and for people)
  artifact.grype.cdx.json  only what may be matched by version: components
                           whose version comes from the package catalogers,
                           and self-reported build records (buildinfo.py; the
                           gate only warns on those).
                           binsbom presence and open-world presence components
                           and cryptographic assets are left out, so no CVE is ever attached to
                           a guessed version.
"""
from __future__ import annotations

import json
import uuid
from copy import deepcopy
from pathlib import Path

from . import labels as L
from .cdx import locations, prop, walk  # noqa: F401  (prop, locations re-exported)
from .jsonio import read_json, write_json


def is_presence(c: dict) -> bool:
    return prop(c, L.P_ORIGIN) == L.ORIGIN_PRESENCE


# Syft catalogers whose version is read from bytes of a binary (version strings),
# not from package metadata, a lockfile or build metadata. Grype may still match
# them, but the gate does not block on them (see gate.py).
HEURISTIC_CATALOGERS = {"binary-classifier-cataloger"}
PROVENANCE_PROP = L.P_PROVENANCE


def provenance(c: dict) -> str:
    if is_presence(c):
        return L.PROV_NONE
    raw = prop(c, "syft:package:foundBy")
    if not raw:
        return L.PROV_UNKNOWN            # no cataloger recorded: not trusted to gate
    return L.PROV_BINARY_HEURISTIC if set(raw.split(",")) & HEURISTIC_CATALOGERS else L.PROV_PACKAGE_METADATA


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
        if prop(c, L.P_ORIGIN) == L.ORIGIN_BUILD_RECORD:
            lib = table.get(c.get("name"))
            for loc in locations(c):
                if lib:
                    by_loc.setdefault((lib, loc), []).append(c["bom-ref"])
    n = 0
    for c in comps:
        if is_presence(c):
            refs = sorted({r for loc in locations(c) for r in by_loc.get((c.get("name"), loc), [])})
            if refs:
                c.setdefault("properties", []).append({"name": L.P_CORROBORATED_BY, "value": ",".join(refs)})
                n += 1
    return n


def _strip_own_properties(comps: list[dict]) -> int:
    """Syft's document must not carry this pipeline's labels (provenance, origin, ...): they are derived
    here, never trusted from input. Returns how many were dropped."""
    n = 0
    for c in walk(comps):
        props = c.get("properties", [])
        keep = [p for p in props if not str(p.get("name", "")).startswith(L.NS)]
        n += len(props) - len(keep)
        if props:
            c["properties"] = keep
    return n


def _build_component(bc: dict) -> dict:
    """A build-record component as made by buildinfo.py, with origin and provenance set here (not taken from
    the input file): it can only ever be review-only."""
    c = deepcopy(bc)
    props = [p for p in c.get("properties", []) if p.get("name") not in (L.P_ORIGIN, L.P_PROVENANCE)]
    c["properties"] = [{"name": L.P_ORIGIN, "value": L.ORIGIN_BUILD_RECORD},
                       {"name": L.P_PROVENANCE, "value": L.PROV_BUILD_RECORD}, *props]
    return c


def _add_openworld(comps: list[dict], openworld: dict) -> tuple[int, int]:
    """Open-world names (devsecops.openworld_presence): no version, origin = presence, so they never reach
    Grype. A name already reported at the same file (by Syft or the fingerprint DB) is not added again."""
    known = {(c.get("name", "").lower(), loc) for c in comps for loc in locations(c)}
    added = skipped = 0
    for oc in openworld.get("components", []):
        if prop(oc, L.P_ORIGIN) != L.ORIGIN_PRESENCE or oc.get("version"):
            raise ValueError(f"open-world component {oc.get('bom-ref')!r} is not a versionless presence finding")
        loc = oc["evidence"]["occurrences"][0]["location"]
        if (oc["name"].lower(), loc) in known:
            skipped += 1
            continue
        c = deepcopy(oc)       # our own step's output; origin and method are still set here, not trusted
        keep = [x for x in c.get("properties", []) if x.get("name") not in (L.P_ORIGIN, "devsecops:match_method")]
        c["properties"] = [{"name": L.P_ORIGIN, "value": L.ORIGIN_PRESENCE},
                           {"name": "devsecops:match_method", "value": "open-world"}, *keep]
        comps.append(c)
        known.add((oc["name"].lower(), loc))
        added += 1
    return added, skipped


def merge(syft_doc: dict, presence: dict, build: dict | None = None,
          openworld: dict | None = None) -> tuple[dict, dict, dict]:
    doc = deepcopy(syft_doc)
    comps = doc.setdefault("components", [])
    spoofed = _strip_own_properties(comps)
    known = {(c.get("name", "").lower(), loc) for c in comps for loc in locations(c)}
    for c in comps:
        if c.get("version") and not is_presence(c):
            c.setdefault("properties", []).append({"name": L.P_PROVENANCE, "value": provenance(c)})
    added = skipped = 0
    for pc in presence.get("components", []):
        loc = pc["evidence"]["occurrences"][0]["location"]
        if (pc["name"].lower(), loc) in known:
            skipped += 1        # Syft already reports this library at this file
            continue
        comps.append(pc)
        added += 1
    ow_added, ow_skipped = _add_openworld(comps, openworld) if openworld is not None else (0, 0)
    build_added = 0
    for bc in (build or {}).get("components", []):
        comps.append(_build_component(bc))
        build_added += 1
    corroborated = corroborate(comps, json.loads(SOURCE_TO_PRESENCE.read_text())) if build_added else 0
    tools = doc.setdefault("metadata", {}).setdefault("tools", {})
    if isinstance(tools, dict):
        tools.setdefault("components", []).append({"type": "application", "name": "binsbom (presence only)"})
        if openworld is not None:
            tools["components"].append({"type": "application", "name": "open-world presence",
                                        "description": json.dumps(openworld.get("params", {}), sort_keys=True)})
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
             "openworld": ({"status": "assessed", "added": ow_added, "already_reported": ow_skipped,
                            "abstained": len(openworld.get("abstained", [])),
                            **({"similar_only": len(openworld["similar"])} if openworld.get("similar") else {}),
                            "in_unchanged_package_files": len(openworld.get("packaged", [])),
                            "elf_files_scanned": openworld.get("elf_files_scanned"),
                            "params": openworld.get("params")} if openworld is not None
                           else {"status": "not assessed"}),
             "grype_components": len(grype["components"])}
    return doc, grype, stats


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="devsecops.merge")
    ap.add_argument("syft"); ap.add_argument("presence")
    ap.add_argument("--build", help="buildinfo.py output (self-reported build records, review-only)")
    ap.add_argument("--openworld", help="openworld_presence.py output (names without a DB, no version)")
    ap.add_argument("--out", required=True); ap.add_argument("--grype-out", required=True)
    a = ap.parse_args(argv)
    doc, grype, stats = merge(read_json(a.syft), read_json(a.presence), read_json(a.build) if a.build else None,
                              read_json(a.openworld) if a.openworld else None)
    write_json(a.out, doc)
    write_json(a.grype_out, grype)
    print(json.dumps(stats))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
