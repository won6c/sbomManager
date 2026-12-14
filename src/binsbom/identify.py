"""Library/version identification and per-CVE code-presence verdicts."""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from importlib import resources

from . import matcher
from .versions import in_range, key

MIN_FUNCTIONS = 3   # distinct matched functions before a library is reported
# Data-only identification (unknown toolchain). Spec-defined tables (CRC-32,
# DEFLATE length/distance codes) are shared by unrelated implementations: the
# libdeflate negative control matched 2 of them. Real zlib binaries in the
# corpus match >= 10. Thresholds were set after that observation; the xz and
# bzip2 negatives were added afterwards and not used to choose them.
MIN_DATA_OBJECTS = 2
MIN_DATA_TABLES = 5

# Banner strings, used only when no fingerprint profile matches.
_BANNER = re.compile(rb"(?:deflate|inflate) (\d+\.\d+(?:\.\d+)*) Copyright")


@dataclass
class Identification:
    library: str
    versions: list[str]                 # candidate set, ascending
    method: str                         # "fingerprint" | "data" | "string"
    profile: str | None = None
    matched: set[str] = field(default_factory=set)   # function names found
    consistent: bool = False            # one version explains every match
    known: dict[str, set[str]] = field(default_factory=dict)  # version -> names in DB
    absent: set[str] = field(default_factory=set)   # proven absent via missing tables

    @property
    def can_prove_absence(self) -> bool:
        return self.method == "fingerprint" and self.consistent


@dataclass
class Verdict:
    cve: str
    state: str          # affected | affected_unverified | not_affected | uncertain
    reason: str
    detail: str = ""


def _best_versions(hits) -> tuple[list[str], int]:
    count = Counter(v for _, e in hits for v in e["versions"])
    if not count:
        return [], 0
    best = max(count.values())
    return sorted((v for v, c in count.items() if c == best), key=key), best


def absent_by_tables(entries, lib: str, versions: list[str], data_hits) -> set[str]:
    """Functions that cannot be linked because a table they always reference
    is missing. Only tables that every known toolchain emitted byte-identically
    count, and only references every known toolchain made."""
    matched = {p.digest for p, _ in data_hits}
    tables = {p.digest: e for p, e in entries if p.kind == "data" and e["library"] == lib}
    profiles = {e["profile"] for _, e in entries if e["kind"] == "func" and e["library"] == lib}
    stable = {d for d, e in tables.items() if set(e["profiles"]) == profiles}
    refs = defaultdict(lambda: defaultdict(list))     # name -> version -> [refs per profile]
    for p, e in entries:
        if p.kind == "func" and e["library"] == lib:
            for v in e["versions"]:
                refs[p.name][v].append(set(p.refs) & stable)
    out = set()
    for name, per_version in refs.items():
        proven = bool(versions)
        for v in versions:
            sets = per_version.get(v, [])
            certain = set.intersection(*sets) if len(sets) == len(profiles) else set()
            certain = {d for d in certain if v in tables[d]["versions"]}
            if not certain or certain & matched:
                proven = False
                break
        if proven:
            out.add(name)
    return out


def identify(path: str, entries) -> list[Identification]:
    func_hits, data_hits = matcher.scan(path, entries)
    by_lib_prof = defaultdict(list)
    for pat, e in func_hits:
        by_lib_prof[(e["library"], e["profile"])].append((pat, e))
    data_by_lib = defaultdict(list)
    for pat, e in data_hits:
        data_by_lib[e["library"]].append((pat, e))

    raw = open(path, "rb").read()
    banner = sorted({m.decode() for m in _BANNER.findall(raw)}, key=key)

    def narrow(versions, extra):
        both = sorted(set(versions) & set(extra), key=key)
        return both or versions

    results = []
    for lib in sorted({l for l, _ in by_lib_prof} | set(data_by_lib)):
        dhits = data_by_lib.get(lib, [])
        dvers, _ = _best_versions(dhits)
        profs = {p: h for (l, p), h in by_lib_prof.items() if l == lib}
        prof, phits = (max(profs.items(), key=lambda kv: len({p.name for p, _ in kv[1]}))
                       if profs else (None, []))
        if len({p.name for p, _ in phits}) >= MIN_FUNCTIONS:
            versions, best = _best_versions(phits)
            consistent = best == len(phits)
            versions = narrow(narrow(versions, dvers), banner)
            known: dict[str, set[str]] = defaultdict(set)
            for p, e in entries:
                if e["library"] == lib and e["profile"] == prof:
                    for v in e["versions"]:
                        known[v].add(e["name"])
            results.append(Identification(
                library=lib, versions=versions, method="fingerprint", profile=prof,
                matched={p.name for p, _ in phits}, consistent=consistent,
                known=dict(known)))
        elif (len({e["object"] for _, e in dhits}) >= MIN_DATA_OBJECTS
              and len({(e["object"], e["code"]) for _, e in dhits}) >= MIN_DATA_TABLES):
            # Unknown toolchain: the library and its version range are still
            # recognisable from its tables, but nothing can be said about which
            # functions are linked.
            versions = narrow(dvers, banner)
            results.append(Identification(
                library=lib, versions=versions, method="data",
                absent=absent_by_tables(entries, lib, versions, dhits)))

    if not results and banner:
        results.append(Identification(library="zlib", versions=banner, method="string"))
    return results


def load_cves(library: str) -> dict:
    text = resources.files(__package__).joinpath(f"data/{library}_cves.json").read_text()
    return json.loads(text)


def verdicts(ident: Identification, cve_data: dict) -> list[Verdict]:
    out = []
    for c in cve_data["cves"]:
        hit = [in_range(v, c["range"]) for v in ident.versions]
        if not any(hit):
            continue  # no candidate version is in the NVD range: nothing to report
        if c.get("outside_library"):
            out.append(Verdict(c["id"], "not_affected", "code_not_present",
                               f"vulnerable code lives in {c['outside_library']}"))
            continue
        need = c["requires_all"]
        if ident.can_prove_absence:
            missing = [f for f in need if f not in ident.matched]
            # absence counts only if the DB would have recognised the function
            # in every candidate version
            provable = [f for f in missing
                        if all(f in ident.known.get(v, ()) for v in ident.versions)]
            if provable:
                out.append(Verdict(c["id"], "not_affected", "code_not_present",
                                   f"not linked: {', '.join(provable)}"))
                continue
            if not missing:
                state = "affected" if all(hit) else "uncertain"
                out.append(Verdict(c["id"], state, "code_present",
                                   f"linked: {', '.join(need)}"))
                continue
        gone = [f for f in need if f in ident.absent]
        if gone:
            out.append(Verdict(c["id"], "not_affected", "code_not_present",
                               f"tables always referenced by {', '.join(gone)} are absent"))
            continue
        state = "affected_unverified" if all(hit) else "uncertain"
        out.append(Verdict(c["id"], state, "version_only",
                           "version is in range; code presence not verifiable"))
    return out
