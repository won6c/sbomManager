"""Source SBOM vs artifact SBOM, classified by origin.

Identity is the package URL without its version: type, namespace, name,
qualifiers (sorted) and subpath must all be equal. Only the PURL spec's own
normalisation is applied (type lowercased; pypi names lowercased with runs of
-_. turned into -). Components without a purl are never joined by name: they
are listed as unresolved. binsbom presence components and build-record
components are never joined to anything: each is its own static-linked entry.

Classes
  artifact-only
    static-linked     found by binsbom inside an ELF (version unknown),     -> review
                      or a self-reported build record (Debian source package
                      linked from a static archive; checked before base-os)
    base-os           OS package (apk / deb / rpm ...)                    -> expected
    expected          matches a trusted policy pattern                    -> expected
    artifact-only     anything else                                       -> review
  source-only
    dev-or-build      matches a trusted policy pattern (test/dev/build)   -> expected
    source-only       anything else                                       -> review
  version-mismatch    same identity, different version sets               -> review
  unresolved          no purl                                             -> review

The policy file is read from a trusted path (the default branch), never from
the PR being checked: a PR must not be able to declare its own drift expected.
"""
from __future__ import annotations

import fnmatch
import json
import re
from collections import defaultdict

from . import labels as L
from .cdx import SKIP_TYPES, purl_type, walk
from .jsonio import read_json, render, write_json, write_text
from .mdsafe import md
from .merge import is_presence, prop

OS_PURL_TYPES = {"apk", "deb", "rpm", "alpm", "alpine", "opkg"}
EXPECTED = {"base-os", "expected", "dev-or-build"}


def identity(purl: str) -> str:
    rest = purl.split("#", 1)
    subpath = rest[1] if len(rest) > 1 else ""
    rest = rest[0].split("?", 1)
    quals = "&".join(sorted(rest[1].split("&"))) if len(rest) > 1 and rest[1] else ""
    path = rest[0]
    if "@" in path.rsplit("/", 1)[-1]:
        path = path[:path.rindex("@")]
    scheme, _, tail = path.partition(":")
    ptype, _, nsname = tail.partition("/")
    ptype = ptype.lower()
    if ptype == "pypi":
        head, _, name = nsname.rpartition("/")
        name = re.sub(r"[-_.]+", "-", name).lower()
        nsname = f"{head}/{name}" if head else name
    out = f"{scheme}:{ptype}/{nsname}"
    return out + (f"?{quals}" if quals else "") + (f"#{subpath}" if subpath else "")


def _purl_type(key: str) -> str:
    return purl_type(key) or ""


def _is_build_record(c: dict) -> bool:
    return prop(c, L.P_ORIGIN) == L.ORIGIN_BUILD_RECORD


def index(doc: dict) -> tuple[dict, list, list]:
    by_key: dict[str, list] = defaultdict(list)
    unresolved, presence = [], []
    for c in walk(doc.get("components", []), SKIP_TYPES):
        if is_presence(c) or _is_build_record(c):
            presence.append(c)          # static-linked entries: never joined to anything
        elif c.get("purl"):
            by_key[identity(c["purl"])].append(c)
        else:
            unresolved.append(c)
    return by_key, unresolved, presence


def _match(key: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(key, p.lower()) for p in patterns)


def _entry(key, comps, cls):
    return {"identity": key, "class": cls, "expected": cls in EXPECTED,
            "versions": sorted({c.get("version") or "?" for c in comps}),
            "locations": sorted({o.get("location") for c in comps
                                 for o in c.get("evidence", {}).get("occurrences", []) if o.get("location")}),
            "found_by": sorted({prop(c, "syft:package:foundBy") or prop(c, L.P_ORIGIN) or "?"
                                for c in comps})}


def compare(source: dict, artifact: dict, policy: dict | None = None) -> dict:
    policy = policy or {}
    exp_art = policy.get("artifact_only_expected", [])
    exp_src = policy.get("source_only_expected", [])
    s_idx, s_unres, _ = index(source)
    a_idx, a_unres, a_pres = index(artifact)
    out = [_entry(identity(c["purl"]) if _is_build_record(c) else c["purl"], [c], "static-linked")
           for c in a_pres]
    for key, comps in a_idx.items():
        if key in s_idx:
            sv = {c.get("version") for c in s_idx[key] if c.get("version")}
            av = {c.get("version") for c in comps if c.get("version")}
            if sv and av and sv != av:
                e = _entry(key, comps, "version-mismatch")
                e["source_versions"] = sorted(sv)
                out.append(e)
            continue
        if _purl_type(key) in OS_PURL_TYPES:
            cls = "base-os"
        elif _match(key, exp_art):
            cls = "expected"
        else:
            cls = "artifact-only"
        out.append(_entry(key, comps, cls))
    for key, comps in s_idx.items():
        if key not in a_idx:
            out.append(_entry(key, comps, "dev-or-build" if _match(key, exp_src) else "source-only"))
    for side, comps in (("source", s_unres), ("artifact", a_unres)):
        grouped: dict = defaultdict(list)
        for c in comps:
            grouped[(c.get("name"), c.get("version") or "?")].append(c)
        for (name, ver), cs in sorted(grouped.items(), key=lambda kv: (str(kv[0][0]), kv[0][1])):
            out.append({"identity": None, "class": "unresolved", "expected": False, "side": side,
                        "name": name, "versions": [ver], "count": len(cs),
                        "locations": sorted({o.get("location") for c in cs
                                             for o in c.get("evidence", {}).get("occurrences", []) if o.get("location")})})
    out.sort(key=lambda e: (e["expected"], e["class"], e.get("identity") or e.get("name") or ""))
    counts: dict[str, int] = defaultdict(int)
    for e in out:
        counts[e["class"]] += e.get("count", 1)
    return {"summary": dict(sorted(counts.items())),
            "review": sum(e.get("count", 1) for e in out if not e["expected"]), "entries": out}


def markdown(result: dict, limit: int = 50) -> str:
    lines = ["### SBOM drift: source vs shipped artifact", "",
             "| class | count |", "|---|---|"]
    lines += [f"| {md(k)} | {md(v)} |" for k, v in list(result["summary"].items())[:20]]
    review = [e for e in result["entries"] if not e["expected"]]
    if review:
        lines += ["", f"**Needs review ({sum(e.get('count', 1) for e in review)})**", "", "| class | component | versions | where |", "|---|---|---|---|"]
        for e in review[:limit]:
            where = md(", ".join(map(str, e.get("locations", [])[:3])), 200)
            n = f" ×{md(e['count'])}" if e.get("count", 1) > 1 else ""
            lines.append(f"| {md(e['class'])} | {md(e.get('identity') or e.get('name'))}{n} | "
                         f"{md(', '.join(map(str, e['versions'][:5])))} | {where} |")
        if len(review) > limit:
            lines.append(f"| … | {len(review) - limit} more in drift.json | | |")
    lines += ["", "_static-linked: found inside an ELF by binsbom (version unknown, so no CVE is attached), or recorded "
              "by a self-reported build record (review-only)._"]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    import argparse
    import sys
    argv = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(prog="devsecops.drift")
    if argv[:1] == ["render"]:
        # trusted re-rendering of a (possibly PR-produced) drift.json
        a = argparse.ArgumentParser(prog="devsecops.drift render")
        a.add_argument("json"); a.add_argument("--markdown", required=True)
        r = a.parse_args(argv[1:])
        return render(r.json, r.markdown, markdown, "drift.json")
    ap.add_argument("source"); ap.add_argument("artifact")
    ap.add_argument("--policy", help="trusted policy JSON (from the default branch)")
    ap.add_argument("--out", required=True); ap.add_argument("--markdown")
    a = ap.parse_args(argv)
    res = compare(read_json(a.source), read_json(a.artifact), read_json(a.policy) if a.policy else None)
    write_json(a.out, res)
    if a.markdown:
        write_text(a.markdown, markdown(res))
    print(json.dumps(res["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
