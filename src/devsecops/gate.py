"""PR gate over Grype JSON results.

Fails only on Critical/High matches for components whose version came from
package metadata (package DB, lockfile, build metadata). Versions Syft read
from version strings inside a binary are "binary-heuristic", and self-reported
build records (buildinfo.py) are "build-record-unverified": their matches are
warnings. Grype never sees binsbom presence components (they
are removed in merge.py); a match on a versionless or pkg:generic component
is still refused here as a second line, reported as a warning instead.

only_fixed (off by default): a Critical/High match with no fixed version
becomes a warning. Off, because a known Critical/High may still need removal,
mitigation or a different base image even when no vendor fix exists.

Ignores come from a trusted file (default branch), each with a reason and an
expiry date; expired ignores stop applying.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import date

from .mdsafe import md
from .merge import grype_eligible, is_presence

# PURL types Grype matches by ecosystem advisories or distro data (Grype docs, 0.122). Anything else is
# "coverage unknown" unless the component carries a CPE.
KNOWN_TYPES = {"apk", "deb", "rpm", "pypi", "npm", "gem", "maven", "golang", "cargo", "nuget", "composer"}
# Distro packages are only covered when Grype has that distro's advisory feed; otherwise it falls back to
# NVD CPE matching on the upstream version (no backport knowledge). Feeds per Grype's distro support list
# (0.122). A distro not listed here is "coverage unknown", e.g. OpenWrt.
DISTRO_TYPES = {"apk", "deb", "rpm"}
GRYPE_DISTROS = {"alpine", "wolfi", "chainguard", "minimos", "debian", "ubuntu", "rhel", "redhat", "centos",
                 "rocky", "almalinux", "ol", "oracle", "amzn", "amazonlinux", "mariner", "azurelinux",
                 "sles", "opensuse-leap", "photon", "echo"}

BLOCK = {"critical", "high"}


def provenance_index(sbom: dict | None) -> dict:
    """(purl) and (name, version) -> set of version provenances seen for it."""
    idx: dict = {}
    if not sbom:
        return idx
    stack = list(sbom.get("components", []))
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))
        prov = next((p.get("value") for p in c.get("properties", [])
                     if p.get("name") == "devsecops:version_provenance"), None)
        if prov is None:
            continue
        for key in (("purl", c.get("purl")), ("nv", c.get("name"), c.get("version"))):
            if key[-1]:
                idx.setdefault(key, set()).add(prov)
    return idx


# Provenance values whose matches are warnings. Anything else (package-metadata, a value not listed here,
# e.g. a typo, or no provenance at all) keeps blocking: the gate fails closed.
WARN_ONLY_PROVENANCE = {"binary-heuristic", "unknown", "build-record-unverified"}


def _not_trusted(idx: dict, row: dict) -> bool:
    """Fail closed: warn only when every component this match could be carries a provenance listed in
    WARN_ONLY_PROVENANCE. Shared purls or names with a package-metadata component keep blocking, and so
    do missing SBOMs, failed lookups and unlisted values."""
    key = ("purl", row["purl"]) if row["purl"] else ("nv", row["package"], row["version"])
    provs = idx.get(key)
    return bool(provs) and provs <= WARN_ONLY_PROVENANCE


def evaluate(grype: dict, ignores: list[dict] | None = None, today: date | None = None,
             only_fixed: bool = False, sbom: dict | None = None) -> dict:
    today = today or date.today()
    prov = provenance_index(sbom)
    active = {i["id"]: i for i in (ignores or []) if date.fromisoformat(i["expires"]) >= today}
    block, warn, ignored = [], [], []
    for m in grype.get("matches", []):
        v, a = m.get("vulnerability", {}), m.get("artifact", {})
        row = {"id": v.get("id"), "severity": v.get("severity"), "package": a.get("name"),
               "version": a.get("version"), "purl": a.get("purl"),
               "fixed_in": (v.get("fix") or {}).get("versions", []),
               # actionability metadata from the data source, not a risk verdict: shown, never used to relax
               "fix_state": (v.get("fix") or {}).get("state") or "unknown",
               "namespace": v.get("namespace")}
        d = _distro(row["purl"])
        if (_purl_type(row["purl"]) in DISTRO_TYPES and d and d not in GRYPE_DISTROS
                and (row["namespace"] or "").startswith("nvd")):
            # still blocks (fail closed), but says what it is
            row["basis"] = f"upstream CPE match; no {d} advisory feed, backport status unknown"
        if row["id"] in active:
            ignored.append({**row, "reason": active[row["id"]]["reason"]})
        elif not row["version"]:
            warn.append({**row, "why": "no version; not allowed to gate"})
        elif _not_trusted(prov, row):
            warn.append({**row, "why": "version not from package metadata (read from a binary, a self-reported build record, or cataloger unknown)"})
        elif (row["severity"] or "").lower() in BLOCK:
            if only_fixed and not row["fixed_in"]:
                warn.append({**row, "why": "no fixed version available"})
            else:
                block.append(row)
        else:
            warn.append(row)
    states = Counter((r["fix_state"], (r["severity"] or "").lower() in BLOCK) for r in block + warn + ignored)
    return {"pass": not block, "only_fixed": only_fixed, "block": block, "warn": warn, "ignored": ignored,
            "fix_state_critical_high": {k: n for (k, hi), n in sorted(states.items()) if hi},
            "coverage": coverage(sbom, grype) if sbom else None}


def _components(sbom: dict):
    stack = list(sbom.get("components", []))
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))
        if c.get("type") not in ("file", "operating-system"):
            yield c


def _purl_type(purl: str | None) -> str | None:
    return purl.split(":", 1)[1].split("/", 1)[0].lower() if purl and purl.startswith("pkg:") else None


def _distro(purl: str | None) -> str | None:
    if not purl or "distro=" not in purl:
        return None
    from urllib.parse import unquote
    d = unquote(purl.split("distro=", 1)[1].split("&", 1)[0]).lower()
    return re.split(r"[-:@]?\d", d, maxsplit=1)[0].rstrip("-") or d


def coverage(sbom: dict, grype: dict) -> dict:
    """Three tiers, so that zero matches is never read as "no vulnerabilities":
      not_assessed   left out of the scanner input (presence findings, no version, crypto assets)
      coverage_unknown  given to the scanner, but its identifier/ecosystem is not one we know it covers
      no_match        given to the scanner, covered type, and no match in the current DB
      matched         at least one match"""
    hit_purl = {m["artifact"].get("purl") for m in grype.get("matches", []) if m["artifact"].get("purl")}
    hit_nv = {(m["artifact"].get("name"), m["artifact"].get("version")) for m in grype.get("matches", [])}
    tiers: dict[str, list] = {"not_assessed": [], "coverage_unknown": [], "no_match": [], "matched": []}
    for c in _components(sbom):
        label = c.get("purl") or f"{c.get('name')}@{c.get('version') or '?'}"
        short = f"{c.get('name')}@{c.get('version')}" if c.get("version") else c.get("name")
        if not grype_eligible(c):
            why = "presence only" if is_presence(c) else ("crypto asset" if c.get("type") == "cryptographic-asset"
                                                          else "no version")
            tiers["not_assessed"].append({"component": label, "name": short, "why": why})
        elif (_purl_type(c.get("purl")) in DISTRO_TYPES and _distro(c.get("purl"))
              and _distro(c.get("purl")) not in GRYPE_DISTROS):
            hit = c.get("purl") in hit_purl or (c.get("name"), c.get("version")) in hit_nv
            tiers["coverage_unknown"].append({"component": label, "name": short, "why": f"no {_distro(c.get('purl'))} advisory feed: "
                                              "NVD CPE on upstream version only, backports unknown"
                                              + ("; has CPE matches" if hit else "")})
        elif c.get("purl") in hit_purl or (c.get("name"), c.get("version")) in hit_nv:
            tiers["matched"].append({"component": label})
        elif _purl_type(c.get("purl")) not in KNOWN_TYPES and not c.get("cpe"):
            tiers["coverage_unknown"].append({"component": label, "name": short, "why": "identifier not known to be covered"})
        else:
            tiers["no_match"].append({"component": label})
    return {k: {"count": len(v), "items": v} for k, v in tiers.items()}


def markdown(r: dict) -> str:
    head = "✅ gate passed" if r["pass"] else f"❌ gate failed: {len(r['block'])} Critical/High"
    lines = [f"### SCA gate: {head}", "",
             f"block {len(r['block'])} · warn {len(r['warn'])} · ignored {len(r['ignored'])}"
             + (" · unfixed Critical/High counted as warn" if r.get("only_fixed") else "")]
    if r.get("fix_state_critical_high"):
        lines += ["", "Critical/High by fix state (data-source metadata, not a risk verdict; all block): "
                  + " · ".join(f"{md(k)} {n}" for k, n in r["fix_state_critical_high"].items())]
    cpe_only = [b for b in r["block"] if b.get("basis")]
    if cpe_only:
        lines += ["", f"{len(cpe_only)} of the blocking matches are upstream CPE matches on a distro without an "
                  "advisory feed: the distro may have backported the fix. They block (fail closed) until reviewed."]
    if r["block"]:
        lines += ["", "| CVE | severity | package | version | fix state | fixed in | source |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {md(b['id'])} | {md(b['severity'])} | {md(b['package'])} | {md(b['version'])} | {md(b['fix_state'])} | "
                  f"{md(', '.join(map(str, b['fixed_in']))) or '-'} | {md(b.get('namespace')) or '-'} |" for b in r["block"][:100]]
        if len(r["block"]) > 100:
            lines.append(f"| … {len(r['block']) - 100} more in gate.json | | | | | | |")
    cov = r.get("coverage")
    if cov:
        lines += ["", "**Lookup coverage** (zero matches is not \"no vulnerabilities\")", "",
                  "| tier | components |", "|---|---|",
                  f"| not assessed (left out of the scanner input) | {cov['not_assessed']['count']} |",
                  f"| coverage unknown (identifier/ecosystem not known to be covered) | {cov['coverage_unknown']['count']} |",
                  f"| no match in current DB | {cov['no_match']['count']} |",
                  f"| matched | {cov['matched']['count']} |"]
        for tier in ("not_assessed", "coverage_unknown"):
            groups: dict[str, list] = {}
            for i in cov[tier]["items"]:
                groups.setdefault(i.get("why", "").split(";")[0], []).append(i)
            for why, items in groups.items():
                names = [i.get("name") or i["component"] for i in items]
                cpe_hits = sum("has CPE matches" in i.get("why", "") for i in items)
                lines.append(f"\n_{tier.replace('_', ' ')}_ ({len(items)}): {md(why)}"
                             + (f"; {cpe_hits} of them have NVD CPE matches" if cpe_hits else "")
                             + " — e.g. " + ", ".join(md(n, 60) for n in names[:6]) + (" …" if len(names) > 6 else ""))
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="devsecops.gate")
    ap.add_argument("grype_json")
    ap.add_argument("--ignores", help="trusted JSON list of {id, reason, expires}")
    ap.add_argument("--only-fixed", action="store_true", help="unfixed Critical/High warn instead of block (off by default)")
    ap.add_argument("--sbom", help="artifact.cdx.json from merge.py, for version provenance")
    ap.add_argument("--out"); ap.add_argument("--markdown")
    a = ap.parse_args(argv)
    r = evaluate(json.load(open(a.grype_json)), json.load(open(a.ignores)) if a.ignores else None,
                 only_fixed=a.only_fixed, sbom=json.load(open(a.sbom)) if a.sbom else None)
    if a.out:
        json.dump(r, open(a.out, "w"), indent=2)
    if a.markdown:
        open(a.markdown, "w").write(markdown(r))
    print(markdown(r))
    return 0 if r["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
