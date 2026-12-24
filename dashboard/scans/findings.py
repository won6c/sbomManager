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
    """Adds `reviews` (newest first), `open` (nobody closed it, or the decision has ended) and `new` (not in the previous
    scan; False when there is nothing to compare with)."""
    old = None if before is None else {r["key"] for r in before}
    out = []
    for r in found:
        mine = reviews.get(r["key"], [])
        out.append({**r, "reviews": mine, "open": not (mine and mine[0].closed), "new": old is not None and r["key"] not in old})
    return out


SEVERITIES = ("critical", "high", "medium", "low")


def by_severity(rows: list[dict]) -> list[int]:
    """Counts for SEVERITIES, then everything else (negligible, unknown)."""
    got = [str(r["severity"]).lower() for r in rows]
    return [got.count(s) for s in SEVERITIES] + [sum(g not in SEVERITIES for g in got)]


def one_per_id(rows: list[dict]) -> list[dict]:
    """A distribution splits one source into many packages, and each repeats the same vulnerability: one row per id, with
    `others`, the number of further packages."""
    out: dict[str, dict] = {}
    for r in sorted(rows, key=lambda r: r["verdict"] != "block"):
        if r["id"] in out:
            out[r["id"]]["others"] += 1
        else:
            out[r["id"]] = {**r, "others": 0}
    return list(out.values())


def urgency(r: dict) -> tuple:
    """Sort key: known to be exploited, then severity, then how likely exploitation is (EPSS), then CVSS."""
    s = str(r["severity"]).lower()
    return (not r.get("kev"), SEVERITIES.index(s) if s in SEVERITIES else 9, -(r.get("epss") or 0),
            -((r.get("cvss") or {}).get("score") or 0), str(r["id"]))
