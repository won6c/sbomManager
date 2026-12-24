"""The findings of a scan that a person reviews, in one shape, with their review and whether they are new."""
from __future__ import annotations

import hashlib
import json

# What identifies a finding. The version of a package and the hash of a file are part of it: when they change,
# the finding is a new one and an old "no problem" does not cover it. Files without a name have no hash in the results.
IDENTITY = {"vuln": ("id", "package", "version"), "name": ("name", "path", "sha256"), "unknown": ("path",),
            "drift": ("class", "name", "versions", "source_versions", "where")}


def key(kind: str, row: dict) -> str:
    return hashlib.sha256(json.dumps([kind, *(row.get(f) for f in IDENTITY[kind])]).encode()).hexdigest()


def rows(data: dict) -> dict[str, list[dict] | None]:
    """kind -> findings; None when the step that produces them did not run."""
    names = data["names"]
    got = {"vuln": data["gate"] and data["gate"]["rows"], "name": names and names["found"],
           "unknown": names["unknown"] if names and names["assessed"] else None, "drift": data["drift"] and data["drift"]["rows"]}
    return {k: None if v is None else [{**r, "kind": k, "key": key(k, r)} for r in v] for k, v in got.items()}


def annotate(found: list[dict], reviews: dict, before: list[dict] | None) -> list[dict]:
    """Adds `review` (or None) and `new` (not in the previous scan; False when there is nothing to compare with)."""
    old = None if before is None else {r["key"] for r in before}
    return [{**r, "review": reviews.get(r["key"]), "new": old is not None and r["key"] not in old} for r in found]
