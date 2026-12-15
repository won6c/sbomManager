"""Fingerprint database: library x version x build profile -> patterns.

Identical patterns across versions are stored once with the set of versions
that produced them, so a match narrows the version to that set.
"""
from __future__ import annotations

import json
from pathlib import Path

from .fingerprint import Pattern, function_names, patterns_from_archive


def build(lib_root: str, library: str, profiles: list[str] | None = None) -> dict:
    """lib_root/<profile>/<version>/libz.a  ->  JSON-serialisable DB."""
    entries: dict[str, dict] = {}
    root = Path(lib_root)
    for prof_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        if profiles and prof_dir.name not in profiles:
            continue
        for ver_dir in sorted(p for p in prof_dir.iterdir() if p.is_dir()):
            archive = next(ver_dir.glob("*.a"))
            # which functions this build compiles at all, fingerprintable or not
            entries[f"symbols:{prof_dir.name}:{ver_dir.name}"] = {
                "name": "", "kind": "symbols", "code": "", "mask": "", "library": library,
                "profile": prof_dir.name, "versions": [ver_dir.name], "profiles": [prof_dir.name],
                "names": sorted(function_names(str(archive))),
            }
            for obj, p in patterns_from_archive(str(archive)):
                # data tables do not depend on the compiler: one entry for all
                profile = "*" if p.kind == "data" else prof_dir.name
                e = entries.setdefault(profile + ":" + p.digest, {
                    "name": p.name, "kind": p.kind, "object": obj,
                    "code": p.code.hex(), "mask": p.mask.hex(),
                    "library": library, "profile": profile, "versions": [],
                    "profiles": [], "refs": list(p.refs),
                })
                if prof_dir.name not in e["profiles"]:
                    e["profiles"].append(prof_dir.name)
                if ver_dir.name not in e["versions"]:
                    e["versions"].append(ver_dir.name)
                # different functions can compile to the same masked bytes
                e.setdefault("aliases", [])
                if p.name not in e["aliases"]:
                    e["aliases"].append(p.name)
    _contained_tables(entries)
    return {"format": 1, "patterns": list(entries.values())}


def _contained_tables(entries: dict) -> None:
    """A table can live inside a bigger table of another release (e.g.
    sha224_test_sum split out of a combined sha256_test_sum). Finding it in a
    binary then says nothing against that release, so the release is added
    to its versions."""
    from .fingerprint import Pattern
    data = [e for e in entries.values() if e["kind"] == "data"]
    blobs: dict[str, bytes] = {}
    for e in data:
        for v in e["versions"]:
            blobs[v] = blobs.get(v, b"") + b"\x00" * 8 + bytes.fromhex(e["code"])
    for e in data:
        p = Pattern(e["name"], bytes.fromhex(e["code"]), bytes.fromhex(e["mask"]), "data")
        a_off, anchor = p.anchor()
        for v, blob in blobs.items():
            if v in e["versions"] or not anchor:
                continue
            pos = blob.find(anchor)
            while pos != -1:
                if p.matches_at(blob, pos - a_off):
                    e["versions"].append(v)
                    break
                pos = blob.find(anchor, pos + 1)


def merge(*dbs: dict) -> dict:
    """Union of DBs; the same pattern from several DBs becomes one entry whose
    versions and profiles are the union."""
    out: dict[tuple, dict] = {}
    for d in dbs:
        for e in d["patterns"]:
            k = (e["library"], e["profile"], e.get("kind", "func"), e["code"], e["mask"],
                 tuple(e["versions"]) if e.get("kind") == "symbols" else ())
            if k not in out:
                out[k] = {**e, "versions": list(e["versions"]),
                          "profiles": list(e.get("profiles", []))}
                continue
            m = out[k]
            m["versions"] += [v for v in e["versions"] if v not in m["versions"]]
            m["profiles"] += [p for p in e.get("profiles", []) if p not in m["profiles"]]
            m["aliases"] = m.get("aliases", []) + [a for a in e.get("aliases", []) if a not in m.get("aliases", [])]
    return {"format": 1, "patterns": list(out.values())}


def mark_generic(db: dict, background: list[str]) -> dict:
    """Flag patterns that also occur in unrelated libraries (spec constants,
    tiny helpers). Flagged patterns never identify a library on their own."""
    from .matcher import find
    items = [(p, e) for p, e in patterns(db) if p.kind in ("func", "data")]
    hit = set()
    for path in background:
        blob = open(path, "rb").read()
        hit |= {id(e) for _, e, _ in find(blob, [(p, e) for p, e in items if id(e) not in hit])}
    for _, e in items:
        e["generic"] = id(e) in hit
    return db


def load(path: str) -> dict:
    raw = Path(path).read_bytes()
    if raw[:2] == b"\x1f\x8b":
        import gzip
        raw = gzip.decompress(raw)
    return json.loads(raw)


def patterns(db: dict) -> list[tuple[Pattern, dict]]:
    return [(Pattern(e["name"], bytes.fromhex(e["code"]), bytes.fromhex(e["mask"]),
                     e.get("kind", "func"), tuple(e.get("refs", ()))), e)
            for e in db["patterns"]]
