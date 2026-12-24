"""Reads the output folder of a pipeline run, or one openworld_presence file, into one summary (used by dashboard/)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from . import labels as L
from .cdx import SKIP_TYPES, locations, prop, walk
from .jsonio import read_json
from .merge import is_presence
from .openworld_presence import P_ROLE

FILES = {"artifact": "artifact.cdx.json", "gate": "gate.json", "drift": "drift.json", "openworld": "openworld.json",
         "status": "status.json", "grype": "grype.json"}
MAX_BYTES = 200 * 1024 * 1024
SEVERITY = ("critical", "high", "medium", "low", "negligible")


def is_names_file(path: Path) -> bool:
    """An output of openworld_presence, by its keys."""
    try:
        d = read_json(path, MAX_BYTES)
    except (OSError, ValueError):
        return False
    return isinstance(d, dict) and {"source", "components", "abstained", "params"} <= d.keys()


def find(path: Path) -> list[Path]:
    """The scans at `path`: itself, or the scan folders and name files directly inside it."""
    if path.is_file():
        return [path]
    if any((path / f).is_file() for f in FILES.values()):
        return [path]
    return [p for p in sorted(path.iterdir())
            if (p.is_dir() and any((p / f).is_file() for f in FILES.values())) or (p.suffix == ".json" and is_names_file(p))]


def _name_row(c: dict) -> dict:
    """A component that has no package record: a name from strings, or a library known by its fingerprint."""
    get = lambda k: prop(c, L.NS + k)                                   # noqa: E731
    how = {"open-world": "strings", "string": "version-string"}.get(get("match_method"), "fingerprint")
    return {"name": c.get("name"), "path": ", ".join(sorted(locations(c))), "sha256": get("file_sha256"), "how": how, "role": prop(c, P_ROLE),
            "loads": prop(c, L.P_LOADS), "share": get("openworld_share"), "matched": get("openworld_matched"),
            "evidence": (get("openworld_evidence_sample") or "").split(" | ")[:6] if how == "strings" else []}


def _score(records: list[dict]) -> dict | None:
    """The CVSS base score to show: the advisory's own record before a related one (Grype's severity comes from the
    former), then v3 before v4 before v2, then the primary source."""
    for rec in records:
        found = [c for c in rec.get("cvss") or [] if (c.get("metrics") or {}).get("baseScore") is not None]
        if found:
            c = min(found, key=lambda c: ({"3": 0, "4": 1}.get(str(c.get("version"))[:1], 2), c.get("type") != "Primary"))
            return {"score": c["metrics"]["baseScore"], "version": c.get("version"), "vector": c.get("vector")}
    return None


def _details(grype: dict) -> dict:
    """(id, package, version) -> what the scanner's data says about how bad and how likely exploited it is."""
    out = {}
    for m in grype.get("matches", []):
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        records = [v, *(m.get("relatedVulnerabilities") or [])]
        epss = [e["epss"] for r in records for e in r.get("epss") or [] if e.get("epss") is not None]
        out[(v.get("id"), a.get("name"), a.get("version"))] = {
            "cvss": _score(records), "epss": max(epss, default=None), "kev": any(r.get("knownExploited") for r in records),
            "about": next((r["description"] for r in records if r.get("description")), None), "link": v.get("dataSource"),
            "aliases": ", ".join(sorted({r["id"] for r in records[1:] if r.get("id") and r["id"] != v.get("id")}))}
    return out


def _licenses(c: dict) -> str:
    got = [x.get("expression") or (x.get("license") or {}).get("id") or (x.get("license") or {}).get("name") for x in c.get("licenses") or []]
    return ", ".join(dict.fromkeys(str(x) for x in got if x))


def _vulnerabilities(gate: dict, grype: dict) -> list[dict]:
    out, details = [], _details(grype)
    for verdict in ("block", "warn", "ignored"):
        for r in gate.get(verdict, []):
            out.append({"verdict": verdict, "id": r.get("id"), "severity": r.get("severity"), "package": r.get("package"),
                        "version": r.get("version"), "fixed_in": ", ".join(map(str, r.get("fixed_in") or [])),
                        "note": r.get("reason") or r.get("why") or r.get("basis"),
                        **details.get((r.get("id"), r.get("package"), r.get("version")), {})})
    rank = {s: i for i, s in enumerate(SEVERITY)}
    order = {"block": 0, "warn": 1, "ignored": 2}
    return sorted(out, key=lambda r: (order[r["verdict"]], not r.get("kev"), rank.get(str(r["severity"]).lower(), 9),
                                      -((r.get("cvss") or {}).get("score") or 0), str(r["id"])))


def load(path: Path) -> dict:
    """A summary of one scan. A step without a result stays None (not run, never zero findings); an unreadable one is listed."""
    docs, unreadable, times = {}, [], []
    for key, file in FILES.items() if path.is_dir() else [("openworld", path)]:
        f = path / file if path.is_dir() else path
        if not f.is_file():
            continue
        times.append(f.stat().st_mtime)
        try:
            docs[key] = read_json(f, MAX_BYTES)
            if not isinstance(docs[key], dict):
                raise ValueError("not an object")
        except (OSError, ValueError):
            docs.pop(key, None)
            unreadable.append(f.name)
    art, gate, drift, names, status, grype = (docs.get(k) for k in FILES)
    comps = [c for c in walk((art or names or {}).get("components", []), SKIP_TYPES)]
    found = [_name_row(c) for c in comps if is_presence(c)]
    abstained = (names or {}).get("abstained", [])
    return {
        "name": path.stem if path.is_file() else path.name,
        "kind": "names" if path.is_file() else "firmware" if status else "image",
        "source": (names or {}).get("source") if path.is_file() else None,
        "time": datetime.fromtimestamp(max(times), timezone.utc).isoformat(timespec="seconds") if times else None,
        "unreadable": unreadable,
        "failed_steps": [f"{k}: {v}" for k, v in ((status or {}).get("steps") or {}).items() if not str(v).startswith("ok")],
        "gate": None if gate is None else {
            "pass": bool(gate.get("pass")), "rows": _vulnerabilities(gate, grype or {}),
            "coverage": {k: v["count"] for k, v in (gate.get("coverage") or {}).items()}},
        "names": None if names is None and art is None else {
            "assessed": names is not None, "found": found,
            "unknown": [{"path": a.get("path"), "reason": a.get("reason")} for a in abstained if not a.get("package")],
            "hints": [{"path": h.get("path"), "name": h.get("similar_to"), "package": h.get("package")}
                      for h in (names or {}).get("similar", [])],
            "in_packages": len((names or {}).get("packaged", [])) + sum(bool(a.get("package")) for a in abstained)},
        "drift": None if drift is None else {
            "review": drift.get("review"),
            "rows": [{"class": e.get("class"), "name": e.get("identity") or e.get("name"), "count": e.get("count", 1),
                      "versions": ", ".join(map(str, e.get("versions", []))),
                      "source_versions": ", ".join(map(str, e.get("source_versions", []))),
                      "where": ", ".join(map(str, e.get("locations", [])[:3]))}
                     for e in drift.get("entries", []) if not e.get("expected")]},
        "components": None if art is None else sorted(
            ({"name": c.get("name"), "version": c.get("version"), "license": _licenses(c),
              "origin": prop(c, L.P_ORIGIN) or prop(c, "syft:package:type") or c.get("type")}
             for c in comps), key=lambda r: (str(r["name"]).lower(), str(r["version"]))),
    }
