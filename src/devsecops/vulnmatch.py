"""OS-package vulnerability matching without Grype, and a cross-check against Grype.

Data (fetched by `db fetch`, then matching is offline):
  Debian  Security Tracker JSON (https://security-tracker.debian.org/tracker/data/json),
          per source package and CVE, per release: status, fixed_version, urgency, nodsa
  Alpine  secdb (https://secdb.alpinelinux.org/v<branch>/{main,community}.json): secfixes
          {fixed version: [CVE ids]}; version "0" lists CVEs that never affected the package

Debian rules (bookworm etc.; checked against every Debian 12 record of a frozen Grype DB, see
evaluations/debmatch notes):
  resolved, fixed_version "0"     not affected
  resolved, fixed_version v       affected when source version < v (dpkg order); fix state fixed
  open + nodsa                    affected, wont-fix
  open + urgency end-of-life      affected, wont-fix  (Grype says not-fixed: a known, listed difference)
  open                            affected, not-fixed
  undetermined                    listed apart, never counted as affected
  TEMP-* ids                      listed apart (no CVE id; Grype drops them)
  kernel headers: not matched, with Grype 0.122.1's own rules for its default
                                  match-upstream-kernel-headers: false (KERNEL_HEADER_RULES)
Alpine: affected when the package version < a secfixes version (apk order). secdb lists fixes only:
an unfixed Alpine vulnerability is not in it, so "no match" is not "not vulnerable".

Matching uses the source package: Syft's PURL upstream= qualifier (name[@version]); without one the
binary name and version. A version these grammars reject is "not assessed", never guessed.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from urllib.parse import unquote

from .cdx import purl_qualifiers, purl_type, walk
from .versions import apk_compare, dpkg_compare, sort_key

DEBIAN_CODENAMES = {"10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}
URGENCY_SEVERITY = {"unimportant": "Negligible", "low": "Low", "low**": "Low", "medium": "Medium",
                    "medium**": "Medium", "high": "High", "high**": "High"}
# Grype 0.122.1 ignoreLinuxKernelHeaders (cmd/grype/cli/commands/root.go), deb rules: (binary name, upstream
# name), both full regex matches, applied to indirect (upstream) matches only.
KERNEL_HEADER_RULES = [(re.compile(r"linux(-.*)?-headers-.*"), re.compile(r"linux.*")),
                       (re.compile(r"linux-libc-dev"), re.compile(r"linux")),
                       (re.compile(r"linux-kbuild-.*"), re.compile(r"linux.*"))]


def kernel_header(name: str, src: str) -> bool:
    return bool(name and src and name != src and any(
        n.fullmatch(name) and u.fullmatch(src) for n, u in KERNEL_HEADER_RULES))
TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
SECDB_URL = "https://secdb.alpinelinux.org/v{branch}/{repo}.json"


# ------------------------------------------------------------------ data

def build_db(tracker: dict | None = None, secdb: list[dict] | None = None, releases=("bookworm",),
             sources: list[dict] | None = None) -> dict:
    """Normalised, smaller DB: only the releases asked for."""
    deb: dict = {r: {} for r in releases}
    for src, cves in (tracker or {}).items():
        for cve, e in cves.items():
            for rel in releases:
                b = e.get("releases", {}).get(rel)
                if b:
                    deb[rel].setdefault(src, {})[cve] = {
                        "status": b.get("status"), "fixed_version": b.get("fixed_version"),
                        "urgency": b.get("urgency"), "nodsa": "nodsa" in b}
    apk: dict = {}
    for doc in secdb or []:
        branch = str(doc.get("distroversion", "")).lstrip("v")
        for item in doc.get("packages", []):
            pkg = item.get("pkg", {})
            for fixed, ids in (pkg.get("secfixes") or {}).items():
                for raw in ids or []:
                    vid = str(raw).split()[0]       # entries may carry a note after the id
                    apk.setdefault(branch, {}).setdefault(pkg.get("name"), {}).setdefault(vid, []).append(str(fixed))
    return {"schema": 1, "built": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "sources": sources or [], "deb": deb, "apk": apk}


def fetch(branches: list[str], out: str) -> dict:
    """Download the Debian tracker and Alpine secdb (network), record what was fetched, build the DB."""
    import urllib.request

    def get(url):
        with urllib.request.urlopen(url, timeout=300) as r:      # noqa: S310  (fixed https URLs)
            raw = r.read()
        return raw, {"url": url, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
                     "fetched": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    sources = []
    raw, meta = get(TRACKER_URL)
    sources.append(meta)
    tracker = json.loads(raw)
    secdb = []
    for b in branches:
        for repo in ("main", "community"):
            raw, meta = get(SECDB_URL.format(branch=b, repo=repo))
            sources.append(meta)
            secdb.append(json.loads(raw))
    db = build_db(tracker, secdb, tuple(DEBIAN_CODENAMES.values()), sources)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(db, f)
    return db


# ------------------------------------------------------------------ matching

def _source(purl: str, name: str, version: str) -> tuple[str, str]:
    up = purl_qualifiers(purl).get("upstream")
    if not up:
        return name, version
    n, sep, v = up.partition("@")
    return n, (v if sep and v else version)


def _distro_version(purl: str) -> tuple[str, str]:
    d = unquote(purl_qualifiers(purl).get("distro", ""))
    m = re.match(r"^([a-z]+)-(\d+(?:\.\d+)*)", d)
    return (m.group(1), m.group(2)) if m else ("", "")


def _row(c, cve, src, srcver, ns, state, fixed, severity, detail):
    return {"vulnerability": {"id": cve, "namespace": ns, "severity": severity,
                              "fix": {"state": state, "versions": [fixed] if fixed else []}},
            "artifact": {"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl"),
                         "type": purl_type(c.get("purl"))},
            "matchDetails": [{"searchedBy": {"package": {"name": src, "version": srcver}}, "found": detail}]}


def _match_deb(c, db, out):
    distro, ver = _distro_version(c["purl"])
    rel = DEBIAN_CODENAMES.get(ver.split(".")[0]) if distro == "debian" else None
    if not rel or rel not in db["deb"]:
        out["not_assessed"].append({"purl": c["purl"], "why": f"no Debian data for distro {distro}-{ver}"})
        return
    src, srcver = _source(c["purl"], c["name"], c["version"])
    ns = f"debian:distro:debian:{ver.split('.')[0]}"
    for cve, e in sorted(db["deb"][rel].get(src, {}).items()):
        if kernel_header(c["name"], src):
            out["kernel_headers"] += 1
            continue
        st, fv = e["status"], e["fixed_version"]
        if st == "undetermined":
            out["undetermined"].append({"id": cve, "purl": c["purl"], "source": src})
            continue
        severity = URGENCY_SEVERITY.get(e.get("urgency") or "", "Unknown")
        detail = {"release": rel, "status": st, "fixed_version": fv, "urgency": e.get("urgency"),
                  "nodsa": e.get("nodsa")}
        if st == "resolved":
            if fv == "0":
                continue
            try:
                affected = dpkg_compare(srcver, fv) < 0
            except ValueError:
                out["not_assessed"].append({"purl": c["purl"], "why": f"version not comparable: {srcver} / {fv}"})
                continue
            row = _row(c, cve, src, srcver, ns, "fixed", fv, severity, detail) if affected else None
        elif st == "open":
            state = "wont-fix" if e.get("nodsa") or e.get("urgency") == "end-of-life" else "not-fixed"
            row = _row(c, cve, src, srcver, ns, state, None, severity, detail)
        else:
            out["not_assessed"].append({"purl": c["purl"], "why": f"unknown tracker status {st} for {cve}"})
            continue
        if row:
            (out["temp"] if cve.startswith("TEMP-") else out["matches"]).append(row)


def _match_apk(c, db, out):
    distro, ver = _distro_version(c["purl"])
    branch = ".".join(ver.split(".")[:2])
    if distro != "alpine" or branch not in db["apk"]:
        out["not_assessed"].append({"purl": c["purl"], "why": f"no secdb for {distro}-{ver}"})
        return
    src = _source(c["purl"], c["name"], c["version"])[0]      # origin name; a version after @ is ignored
    for vid, fixes in sorted(db["apk"][branch].get(src, {}).items()):
        real = [f for f in fixes if f != "0"]
        if not real:
            continue                                  # listed under "0": never affected
        try:
            fixed = min(real, key=sort_key("apk"))
            affected = apk_compare(c["version"], fixed) < 0
        except ValueError:
            out["not_assessed"].append({"purl": c["purl"], "why": f"version not comparable: {c['version']} / {real}"})
            continue
        if affected:
            out["matches"].append(_row(c, vid, src, c["version"], f"alpine:distro:alpine:{branch}", "fixed",
                                       fixed, "Unknown", {"branch": branch, "secfixes": real}))


def match(sbom: dict, db: dict) -> dict:
    out = {"matches": [], "temp": [], "undetermined": [], "not_assessed": [], "kernel_headers": 0,
           "db": {"built": db.get("built"), "sources": db.get("sources")}}
    for c in walk(sbom.get("components", [])):
        t = purl_type(c.get("purl"))
        if not c.get("version") or t not in ("deb", "apk"):
            continue
        (_match_deb if t == "deb" else _match_apk)(c, db, out)
    out["summary"] = {"matches": len(out["matches"]), "temp": len(out["temp"]),
                      "undetermined": len(out["undetermined"]), "not_assessed": len(out["not_assessed"]),
                      "kernel_headers_skipped": out["kernel_headers"],
                      "by_fix_state": _count(r["vulnerability"]["fix"]["state"] for r in out["matches"])}
    return out


def _count(it) -> dict:
    d: dict = {}
    for x in it:
        d[x] = d.get(x, 0) + 1
    return dict(sorted(d.items()))


# ------------------------------------------------------------------ cross-check with Grype

def _key(m: dict) -> tuple:
    a = m["artifact"]
    return (a.get("name"), a.get("version"), m["vulnerability"]["id"])


def _searched(m: dict | None) -> dict:
    return ((m or {}).get("matchDetails") or [{}])[0].get("searchedBy", {}).get("package", {})


def _first_fix(m: dict | None):
    return ((((m or {}).get("vulnerability") or {}).get("fix") or {}).get("versions") or [None])[0]


def _our_entry(db: dict, m: dict, src: str, vid: str):
    """Our own data for a row Grype reported: ("deb", tracker entry) / ("apk", fixed versions) / None."""
    purl = m["artifact"].get("purl", "")
    distro, ver = _distro_version(purl)
    if purl_type(purl) == "deb":
        rel = DEBIAN_CODENAMES.get(ver.split(".")[0]) if distro == "debian" else None
        e = db.get("deb", {}).get(rel, {}).get(src, {}).get(vid) if rel else None
        return ("deb", e) if e else None
    fixes = db.get("apk", {}).get(".".join(ver.split(".")[:2]), {}).get(src, {}).get(vid)
    return ("apk", fixes) if fixes else None


def _cause(side, key, om, gm, ignored, recs, db) -> str:
    """First rule that applies. A rule fires only on evidence; when both data sets hold the same record
    and the two tools still disagree, the cause is a version comparison or a matching rule, i.e. exactly
    where a bug would be, so it stays "unexplained" for a person instead of a benign-sounding label."""
    vid = key[2]
    if side == "ours-only":
        if key in ignored:
            return "grype-suppressed"
        if recs is None:
            return "unexplained"
        src = _searched(om).get("name")
        rec = recs.get((src, vid))
        if rec is None:
            return "source-mapping" if (key[0], vid) in recs and key[0] != src else "data-coverage"
        if rec.get("kind") == "unaffected" or rec.get("fixed") != _first_fix(om):
            return "data-value"
        return "unexplained"
    src = _searched(gm).get("name")
    if src and src != _source(gm["artifact"].get("purl", ""), gm["artifact"]["name"], gm["artifact"]["version"])[0]:
        return "source-mapping"
    if db is None:
        return "unexplained"
    if gm["artifact"].get("type") == "deb" and kernel_header(key[0], src):
        return "interpretation"                       # our kernel-headers rule
    ours = _our_entry(db, gm, src, vid)
    if ours is None:
        return "data-coverage"
    kind, e = ours
    if kind == "deb":
        if e.get("status") == "undetermined":
            return "interpretation"                   # we list undetermined apart
        if e.get("status") == "resolved" and e.get("fixed_version") != _first_fix(gm):
            return "data-value"                       # includes "0": our data says never affected
        return "unexplained"
    real = [f for f in e if f != "0"]
    if not real:
        return "data-value"
    return "data-value" if min(real, key=sort_key("apk")) != _first_fix(gm) else "unexplained"


def compare(ours: dict, grype: dict, grype_records: dict | None = None, db: dict | None = None) -> dict:
    """Agreement on (binary package, version, vulnerability id) for distro matches. Grype is not ground
    truth: every disagreement gets a cause, first rule that applies (see _cause):
      grype-suppressed   ours-only, and Grype hid it (ignoredMatches)
      source-mapping     the two searched different source names
      data-coverage      the id is not in the other tool's data (grype_records: Grype DB rows; db: ours)
      data-value         both hold the record with a different fixed version, or one says never affected
      interpretation     grype-only, ours deliberately not counted (undetermined, kernel headers)
      unexplained        no evidence for any of the above, including "same record, different verdict"
    Without grype_records (ours-only) or db (grype-only) the data rules cannot fire."""
    def distro_rows(doc, key="matches"):
        return {_key(m): m for m in doc.get(key, []) if (m.get("artifact", {}).get("type") in ("deb", "apk"))
                and str(m["vulnerability"].get("namespace", "")).split(":")[1:2] == ["distro"]}
    o, g = distro_rows(ours), distro_rows(grype)
    ign = distro_rows(grype, "ignoredMatches")
    both = sorted(set(o) & set(g))
    rows = []
    for side, keys in (("ours-only", sorted(set(o) - set(g))), ("grype-only", sorted(set(g) - set(o)))):
        for k in keys:
            m = o.get(k) or g.get(k)
            rows.append({"side": side, "package": k[0], "version": k[1], "id": k[2],
                         "cause": _cause(side, k, o.get(k), g.get(k), ign, grype_records, db),
                         "namespace": m["vulnerability"].get("namespace")})
    fix_agree = _count(f"{o[k]['vulnerability']['fix']['state']}|{g[k]['vulnerability'].get('fix', {}).get('state')}"
                       for k in both)
    return {"both": len(both), "ours_only": sum(r["side"] == "ours-only" for r in rows),
            "grype_only": sum(r["side"] == "grype-only" for r in rows),
            "causes": _count(f"{r['side']}:{r['cause']}" for r in rows),
            "fix_state_pairs_on_agreement": fix_agree, "disagreements": rows}


def grype_records(db_path: str, distro: str, version: str) -> dict:
    """(package, vulnerability id) -> {"kind", "fixed", "state"} for one distro release, read straight
    from a Grype v6 DB (SQLite, opened read-only). One query instead of a `grype db search` per row."""
    import sqlite3
    con = sqlite3.connect(f"file:{db_path}?mode=ro&immutable=1", uri=True)
    os_ids = [r[0] for r in con.execute("select id from operating_systems where name=? and major_version=?",
                                        (distro, version.split(".")[0]))]
    out: dict = {}
    for kind, table in (("affected", "affected_package_handles"), ("unaffected", "unaffected_package_handles")):
        q = (f"select v.name, p.name, b.value from {table} a join vulnerability_handles v on v.id=a.vulnerability_id "
             f"join packages p on p.id=a.package_id left join blobs b on b.id=a.blob_id "
             f"where a.operating_system_id in ({','.join('?' * len(os_ids))})")
        for vid, pkg, blob in con.execute(q, os_ids) if os_ids else []:
            rng = (json.loads(blob) if blob else {}).get("ranges", [{}])[0]
            fix = rng.get("fix", {})
            out[(pkg, vid)] = {"kind": kind, "fixed": fix.get("version"), "state": fix.get("state")}
    return out


def records_from_jsonl(path: str) -> dict:
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            fix = ((r.get("blob") or {}).get("ranges") or [{}])[0].get("fix", {})
            out[(r["pkg"], r["cve"])] = {"kind": r["kind"], "fixed": fix.get("version"), "state": fix.get("state")}
    return out


def main(argv=None) -> int:
    import argparse

    from .jsonio import read_json, write_json
    argv = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(prog="devsecops.vulnmatch")
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="download tracker + secdb and build the DB (network)")
    f.add_argument("--alpine", action="append", default=[], help="Alpine branch, e.g. 3.20 (repeatable)")
    f.add_argument("-o", "--out", required=True)
    b = sub.add_parser("build", help="build the DB from files already downloaded")
    b.add_argument("--tracker"); b.add_argument("--secdb", action="append", default=[])
    b.add_argument("--release", action="append", default=[], help="Debian codename (default bookworm)")
    b.add_argument("-o", "--out", required=True)
    m = sub.add_parser("match", help="match an SBOM (CycloneDX) offline")
    m.add_argument("sbom"); m.add_argument("--db", required=True); m.add_argument("-o", "--out", required=True)
    c = sub.add_parser("compare", help="cross-check against Grype JSON")
    c.add_argument("ours"); c.add_argument("grype"); c.add_argument("-o", "--out", required=True)
    c.add_argument("--grype-db", help="Grype v6 vulnerability.db (SQLite) used for the Grype run")
    c.add_argument("--distro", default="debian:12", help="distro:version for --grype-db (default debian:12)")
    c.add_argument("--grype-records", help="JSONL dump of Grype DB rows instead of --grype-db")
    c.add_argument("--db", help="our DB (fetch/build output): lets grype-only rows get a data cause")
    a = ap.parse_args(argv)
    if a.cmd == "fetch":
        db = fetch(a.alpine, a.out)
        print(json.dumps({"sources": len(db["sources"]), "deb_releases": list(db["deb"]), "apk": list(db["apk"])}))
    elif a.cmd == "build":
        srcs = []
        for p in [a.tracker, *a.secdb]:
            if p:
                with open(p, "rb") as fh:
                    srcs.append({"file": p, "sha256": hashlib.sha256(fh.read()).hexdigest()})
        db = build_db(read_json(a.tracker) if a.tracker else None, [read_json(p) for p in a.secdb],
                      tuple(a.release or ["bookworm"]), srcs)
        write_json(a.out, db)
    elif a.cmd == "match":
        r = match(read_json(a.sbom), read_json(a.db))
        write_json(a.out, r)
        print(json.dumps(r["summary"]))
    else:
        recs = None
        if a.grype_db:
            d, _, v = a.distro.partition(":")
            recs = grype_records(a.grype_db, d, v)
        elif a.grype_records:
            recs = records_from_jsonl(a.grype_records)
        r = compare(read_json(a.ours), read_json(a.grype), recs, read_json(a.db) if a.db else None)
        write_json(a.out, r)
        print(json.dumps({k: r[k] for k in ("both", "ours_only", "grype_only", "causes")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
