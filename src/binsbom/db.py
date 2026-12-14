"""Fingerprint database: library x version x build profile -> patterns.

Identical patterns across versions are stored once with the set of versions
that produced them, so a match narrows the version to that set.
"""
from __future__ import annotations

import json
from pathlib import Path

from .fingerprint import Pattern, patterns_from_archive


def build(lib_root: str, library: str, profiles: list[str] | None = None) -> dict:
    """lib_root/<profile>/<version>/libz.a  ->  JSON-serialisable DB."""
    entries: dict[str, dict] = {}
    root = Path(lib_root)
    for prof_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        if profiles and prof_dir.name not in profiles:
            continue
        for ver_dir in sorted(p for p in prof_dir.iterdir() if p.is_dir()):
            archive = next(ver_dir.glob("*.a"))
            for obj, p in patterns_from_archive(str(archive)):
                # data tables do not depend on the compiler: one entry for all
                profile = prof_dir.name if p.kind == "func" else "*"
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
    return {"format": 1, "patterns": list(entries.values())}


def merge(*dbs: dict) -> dict:
    return {"format": 1, "patterns": [p for d in dbs for p in d["patterns"]]}


def load(path: str) -> dict:
    return json.loads(Path(path).read_text())


def patterns(db: dict) -> list[tuple[Pattern, dict]]:
    return [(Pattern(e["name"], bytes.fromhex(e["code"]), bytes.fromhex(e["mask"]),
                     e.get("kind", "func"), tuple(e.get("refs", ()))), e)
            for e in db["patterns"]]
