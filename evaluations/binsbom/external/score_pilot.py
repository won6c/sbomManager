"""External-binary pilot: scan (step 1) and score (step 2). Frozen before the scan.

  python score_pilot.py digest <corpus_out>                 -> prints the scan inputs frozen in FREEZE.json
  python score_pilot.py scan  <external_out> <corpus_out>   -> <external_out>/scan.jsonl
  python score_pilot.py score <external_out>                -> evaluations/binsbom/external/RESULTS.md

Scan: binsbom with the full DB built from the in-sample corpus (Alpine musl, gcc/clang; no Debian build in it),
through the same identify()+verdicts() entry point as evaluations/binsbom/evaluate.py, and the cve-bin-tool 3.4
baseline (its version checkers + the same CVE ranges; not cve-bin-tool's end-to-end output). The scan refuses to
start unless the corpus digest, cve-bin-tool version and binsbom source digest match FREEZE.json.
Variants: stripped, and scrubbed where scrub.py validated it AND binsbom's matched functions equal those of the
stripped copy (otherwise that scrubbed observation is dropped and counted).

Unit of analysis = one archive build of the target library (one per (build, library): every build installs one
Debian version per library, and release-day archives differ from final ones, checked below from archive hashes).
Headline rates are given pooled (micro) and as the mean over archive builds (macro), each with a 95% bootstrap
interval that resamples archive builds.
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(REPO / "src"))

FLAG = {"affected", "affected_unverified", "uncertain"}
SAYS_ABSENT = {"code_not_present", "requires_configuration"}
ARCH = {"zlib": ["libz.a"], "mbedtls": ["libmbedtls.a", "libmbedx509.a", "libmbedcrypto.a"], "sqlite": ["libsqlite3.a"],
        "expat": ["libexpat.a"], "lz4": ["liblz4.a"], "zstd": ["libzstd.a"], "pcre2": ["libpcre2-8.a"],
        "libyaml": ["libyaml.a"], "json-c": ["libjson-c.a"], "c-ares": ["libcares.a"], "nghttp2": ["libnghttp2.a"]}


def tree_digest(root: Path, paths):
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(str(p.relative_to(root)).encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def corpus_digest(corpus: Path):
    """Every file the DB is built from: the library archives of every profile and the background archives."""
    files = [p for p in (corpus / "lib").rglob("*") if p.is_file()] + list((corpus / "background").glob("*.a"))
    return tree_digest(corpus, files)


def binsbom_digest():
    root = REPO / "src/binsbom"
    return tree_digest(root, [p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts])


def db_versions():
    import re
    out = {}
    for p in (HERE.parent / "corpus/libs").glob("*/lib.sh"):
        m = re.search(r'^VERSIONS="([^"]+)"', p.read_text(), re.M)
        out[p.parent.name] = set(m.group(1).split()) if m else set()
    return out


def cbt_sqlite_map_digest():
    """cve-bin-tool's sqlite checker maps SQLITE_SOURCE_ID -> version from a cache it refreshes from sqlite.org
    every 30 days: the mapping rows are a scan input."""
    import sqlite3
    db = Path.home() / ".cache/cve-bin-tool/version_map.db"
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = sorted(con.execute("SELECT * FROM sqlite").fetchall())
    con.close()
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def scan_inputs(corpus: Path):
    import importlib.metadata as md
    import subprocess
    pip = subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True, check=True).stdout
    return {"corpus_digest": corpus_digest(corpus), "binsbom_src_digest": binsbom_digest(),
            "cve_bin_tool": md.version("cve-bin-tool"), "python_env": hashlib.sha256(pip.encode()).hexdigest(),
            "cbt_sqlite_map": cbt_sqlite_map_digest()}


def scan(O: Path, corpus: Path):
    freeze = json.loads((HERE / "FREEZE.json").read_text())
    for k, v in scan_inputs(corpus).items():
        if freeze["scan_inputs"][k] != v:
            sys.exit(f"refusing to scan: {k} = {v}, frozen {freeze['scan_inputs'][k]}")
    import importlib
    import evaluate as ev
    from binsbom.identify import identify, verdicts
    from cve_bin_tool.strings import Strings  # noqa: F401  fail before the first binary, not after
    for mod, cls in ev.CHECKERS.values():
        getattr(importlib.import_module(mod), cls)
    if cbt_sqlite_map_digest() != freeze["scan_inputs"]["cbt_sqlite_map"]:  # importing may refresh it
        sys.exit("refusing to scan: cve-bin-tool sqlite version map changed on import")
    cves = {lib: json.loads((REPO / f"src/binsbom/data/{lib}_cves.json").read_text()) for lib in ev.LIBRARIES}
    db = ev.build_db(corpus)
    scrub = json.loads((O / "scrub_results.json").read_text())
    with open(O / "scan.jsonl", "w") as out:
        for r in map(json.loads, open(O / "truth.jsonl")):
            stem = O / r["path"][:-len(".plain")]
            variants = ["stripped"] + (["scrubbed"] if scrub.get(r["path"], [1])[0] == 0 else [])
            for var in variants:
                p = f"{stem}.{var}"
                res = {}
                for i in identify(p, db):
                    res[i.library] = {"versions": list(i.versions), "method": i.method,
                                      "matched": sorted(i.matched),
                                      "verdicts": [[v.cve, v.state, v.reason] for v in verdicts(i, cves[i.library])]}
                out.write(json.dumps({"path": r["path"], "variant": var, "ours": res,
                                      "baseline": ev._baseline(p, cves)}) + "\n")
                out.flush()
                print(r["path"], var, sorted(res), file=sys.stderr)


# ---------------------------------------------------------------- scoring helpers

def archive_ids(O: Path, build: str):
    hashes = {}
    for line in open(O / build / "archives.sha256"):
        h, p = line.split(None, 1)
        hashes[Path(p.strip()).name] = h
    return {lib: "+".join(hashes[a] for a in arcs) for lib, arcs in ARCH.items() if all(a in hashes for a in arcs)}


def boot(clusters, num, den, B=2000):
    ks = [k for k in clusters if clusters[k][den]]
    rng = random.Random(0)
    mic, mac = [], []
    for _ in range(B):
        pick = [rng.choice(ks) for _ in ks]
        mic.append(sum(clusters[k][num] for k in pick) / sum(clusters[k][den] for k in pick))
        mac.append(sum(clusters[k][num] / clusters[k][den] for k in pick) / len(pick))
    mic.sort()
    mac.sort()
    lo, hi = int(0.025 * B), int(0.975 * B) - 1
    return (mic[lo], mic[hi]), (mac[lo], mac[hi])


def fmt_rate(clusters, num, den):
    ks = [k for k in clusters if clusters[k][den]]
    if not ks:
        return "n/a", "n/a", "0"
    n = sum(clusters[k][num] for k in ks)
    d = sum(clusters[k][den] for k in ks)
    macro = sum(clusters[k][num] / clusters[k][den] for k in ks) / len(ks)
    (a, b), (c, e) = boot(clusters, num, den)
    return f"{n}/{d} = {n / d:.2f} [{a:.2f}, {b:.2f}]", f"{macro:.2f} [{c:.2f}, {e:.2f}]", str(len(ks))


def score(O: Path):
    import evaluate as ev
    truth = {r["path"]: r for r in map(json.loads, open(O / "truth.jsonl"))}
    by = defaultdict(dict)
    for s in map(json.loads, open(O / "scan.jsonl")):
        by[s["path"]][s["variant"]] = s
    assert set(by) == set(truth), "scan does not cover every truth row"
    dropped = []
    for path, v in by.items():
        if "scrubbed" in v:
            a = {k: x["matched"] for k, x in v["stripped"]["ours"].items()}
            b = {k: x["matched"] for k, x in v["scrubbed"]["ours"].items()}
            if a != b:
                dropped.append(path)
                del v["scrubbed"]
    ids = {b: archive_ids(O, b) for b in ("bullseye", "bullseye-release", "trixie")}
    # a release-day archive byte-identical to the final one is the same archive build, not a second unit
    # (json-c: the Debian 11 security update changed only the json_parse example app): drop those rows
    same = sorted(lib for lib in ids["bullseye-release"] if ids["bullseye-release"][lib] == ids["bullseye"].get(lib))
    for path in [p for p, t in truth.items() if t["build"] == "bullseye-release" and t["library"] in same]:
        del truth[path], by[path]
    dbv = db_versions()
    names = ev.LIBRARIES
    L = []
    w = L.append
    w("# External-binary pilot: Debian-built archives\n")
    w("Pre-registered: plan_pilot_v2.md + amendment 1, Codex-reviewed; truth, adjudications, version table, scorer and")
    w("input hashes (FREEZE.json) were committed before the scan. binsbom DB = the in-sample corpus only (Alpine musl,")
    w("gcc 13 / clang 17); no Debian build was fingerprinted. Supported claim: *given our CVE metadata*, how binsbom's")
    w("library / version / function identification transfers to Debian-built archives for these callers. The release-day")
    w("set is a challenge set chosen to contain unfixed CVEs: its rates are challenge-set sensitivity, not population recall.\n")
    w("Rates: pooled n/d [95% CI] and mean over archive builds [95% CI]; intervals resample archive builds (2000 draws).\n")
    w(f"Release-day archives identical to the final ones, dropped as duplicate archive builds: {same or 'none'}\n")
    w(f"Scrubbed observations dropped because binsbom's matched functions changed vs stripped: {len(dropped)}\n")

    for var in ("stripped", "scrubbed"):
        rows = [(truth[p], v[var]) for p, v in by.items() if var in v]
        w(f"\n## Variant: {var} ({len(rows)} binaries)\n")

        # -- headline rates, clustered by archive build
        cl = {"ours": defaultdict(Counter), "baseline": defaultdict(Counter)}
        for t, s in rows:
            if t["library"] not in ARCH:
                continue
            k = (t["build"], t["library"], ids[t["build"]].get(t["library"]))
            for tool in cl:
                got = s[tool].get(t["library"])
                c = cl[tool][k]
                c["bin"] += 1
                c["det"] += got is not None
                if not got:
                    flagged = set()
                elif tool == "ours":
                    flagged = {cv for cv, st, _ in got.get("verdicts", []) if st in FLAG}
                else:
                    flagged = set(got.get("flagged", []))
                for cid, lab in t.get("labels", {}).items():
                    key = {"Affected": "aff", "Fixed": "fix", "Not Present": "np"}.get(
                        lab, "na" if lab.startswith("Not Affected") else "unk")
                    c[key] += 1
                    c[key + "_f"] += cid in flagged
        w("### Headline rates\n")
        w("| measure | tool | pooled | mean over archive builds | archive builds |")
        w("|---|---|---|---|---|")
        for label, num, den in (("target library detected", "det", "bin"),
                                ("alert on Affected (challenge-set sensitivity)", "aff_f", "aff"),
                                ("alert on verified backport-Fixed (false alert)", "fix_f", "fix"),
                                ("alert on Not Present (false alert)", "np_f", "np"),
                                ("alert on Not Affected (false alert)", "na_f", "na")):
            for tool, name in (("ours", "binsbom"), ("baseline", "cve-bin-tool 3.4 checkers + same ranges")):
                a, b, n = fmt_rate(cl[tool], num, den)
                w(f"| {label} | {name} | {a} | {b} | {n} |")
        unk = sum(c["unk"] for c in cl["ours"].values())
        w(f"\nUnknown-truth (binary, CVE) pairs excluded from every alert rate: {unk}\n")

        w("### Per archive build (binsbom · baseline)\n")
        w("| build | library | binaries | detected | Affected flagged | Fixed flagged | Not Present flagged | Not Affected flagged |")
        w("|---|---|---|---|---|---|---|---|")
        for k in sorted(cl["ours"]):
            o, b = cl["ours"][k], cl["baseline"][k]

            def pair(x, y, o=o, b=b):
                return f"{o[x]}/{o[y]} · {b[x]}/{b[y]}" if o[y] else "-"
            w(f"| {k[0]} | {k[1]} | {o['bin']} | {o['det']} · {b['det']} | {pair('aff_f', 'aff')} | "
              f"{pair('fix_f', 'fix')} | {pair('np_f', 'np')} | {pair('na_f', 'na')} |")

        # -- library identification over all DB names
        w("\n### Library identification over every DB library name (truth = linker map)\n")
        w("Each binary x each DB library name is one decision.\n")
        w("| build | tool | present: reported / decisions | absent: falsely reported / decisions | binaries with a false report / binaries |")
        w("|---|---|---|---|---|")
        for build in ("bullseye-release", "bullseye", "trixie"):
            for tool, name in (("ours", "binsbom"), ("baseline", "cve-bin-tool")):
                c = Counter()
                for t, s in rows:
                    if t["build"] != build:
                        continue
                    rep = set(s[tool]) & set(names)
                    tru = set(t["libraries"]) & set(names)
                    c["tp"] += len(rep & tru)
                    c["pos"] += len(tru)
                    c["fp"] += len(rep - tru)
                    c["neg"] += len(names) - len(tru)
                    c["bin"] += 1
                    c["binfp"] += bool(rep - tru)
                w(f"| {build} | {name} | {c['tp']}/{c['pos']} | {c['fp']}/{c['neg']} | {c['binfp']}/{c['bin']} |")
        w("\nNegatives (no DB library in the map; hard negatives link similar libraries outside the DB):\n")
        w("| binary | libraries in map | binsbom | cve-bin-tool |")
        w("|---|---|---|---|")
        for t, s in rows:
            if t["library"] not in ARCH:
                w(f"| {t['build']}/{t['caller']} | {', '.join(t['libraries']) or '-'} | "
                  f"{', '.join(sorted(s['ours'])) or '-'} | {', '.join(sorted(s['baseline'])) or '-'} |")

        # -- version
        w("\n### Version of the target library (every target binary is in the denominator)\n")
        w("| tool | truth version in DB? | binaries | not detected | detected, no version | set contains truth | "
          "singleton = truth | wrong set | mean set size (when given) |")
        w("|---|---|---|---|---|---|---|---|---|")
        methods = Counter()
        for tool, name in (("ours", "binsbom"), ("baseline", "cve-bin-tool")):
            vv = defaultdict(Counter)
            for t, s in rows:
                if "version" not in t:
                    continue
                c = vv["in DB" if t["version"] in dbv.get(t["library"], ()) else "not in DB"]
                c["n"] += 1
                got = s[tool].get(t["library"])
                if tool == "ours" and got:
                    methods[got["method"]] += 1
                if not got:
                    c["miss"] += 1
                elif not got["versions"]:
                    c["nov"] += 1
                else:
                    c["given"] += 1
                    c["size"] += len(got["versions"])
                    c["contains"] += t["version"] in got["versions"]
                    c["exact"] += got["versions"] == [t["version"]]
                    c["wrong"] += t["version"] not in got["versions"]
            for k in ("in DB", "not in DB"):
                c = vv[k]
                if c["n"]:
                    ms = f"{c['size'] / c['given']:.1f}" if c["given"] else "-"
                    w(f"| {name} | {k} | {c['n']} | {c['miss']} | {c['nov']} | {c['contains']} | {c['exact']} | "
                      f"{c['wrong']} | {ms} |")
        w(f"\nbinsbom identification method for detected target libraries: {dict(methods)}\n")

        # -- function evidence
        w("### Function evidence (binsbom verdict reason vs fix-function truth, all labels incl. Fixed)\n")
        w("says linked = code_present; says absent = code_not_present / requires_configuration; abstains = version_only")
        w("or no verdict (no candidate version in the CVE range, or library not detected).\n")
        w("| build | truth | says linked | says absent | abstains |")
        w("|---|---|---|---|---|")
        for build in ("bullseye-release", "bullseye", "trixie"):
            fe = defaultdict(Counter)
            for t, s in rows:
                if t["build"] != build or "labels" not in t:
                    continue
                got = s["ours"].get(t["library"]) or {}
                reason = {cv: rs for cv, _, rs in got.get("verdicts", [])}
                for cid, lab in t["labels"].items():
                    tf = "absent" if lab == "Not Present" else "unknown" if lab.startswith("Unknown (inlined") else "linked"
                    rs = reason.get(cid)
                    fe[tf]["linked" if rs == "code_present" else "absent" if rs in SAYS_ABSENT else "abstain"] += 1
            for tf in ("linked", "absent", "unknown"):
                if fe[tf]:
                    w(f"| {build} | {tf} | {fe[tf]['linked']} | {fe[tf]['absent']} | {fe[tf]['abstain']} |")

        # -- backport pairs
        w("\n### Backport pairs (same upstream version and caller; release-day Affected vs final verified Fixed)\n")
        w("| library | caller | CVE | binsbom release-day | binsbom final | baseline release-day | baseline final |")
        w("|---|---|---|---|---|---|---|")
        idx = {(t["build"], t["library"], t["caller"]): (t, s) for t, s in rows}
        npairs = Counter()
        for (b, lib, caller), (t, s) in sorted(idx.items()):
            if b != "bullseye-release" or ("bullseye", lib, caller) not in idx:
                continue
            t2, s2 = idx[("bullseye", lib, caller)]
            for cid, lab in sorted(t["labels"].items()):
                if lab != "Affected" or t2["labels"].get(cid) != "Fixed":
                    continue

                def ours(sx, lib=lib, cid=cid):
                    v = {cv: (st, rs) for cv, st, rs in (sx["ours"].get(lib) or {}).get("verdicts", [])}
                    st, rs = v.get(cid, ("none", "no verdict"))
                    return f"{'FLAG' if st in FLAG else 'quiet'} ({st}/{rs})"

                def base(sx, lib=lib, cid=cid):
                    return "FLAG" if cid in (sx["baseline"].get(lib) or {}).get("flagged", []) else "quiet"
                a, b2 = ours(s), ours(s2)
                npairs["n"] += 1
                npairs["distinguished"] += a.startswith("FLAG") and b2.startswith("quiet")
                w(f"| {lib} | {caller} | {cid} | {a} | {b2} | {base(s)} | {base(s2)} |")
        w(f"\nPairs: {npairs['n']}; binsbom flags release-day and stays quiet on final (distinguishes the backport): "
          f"{npairs['distinguished']}\n")
    (HERE / "RESULTS.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "digest":
        print(json.dumps(scan_inputs(Path(sys.argv[2]))))
    elif cmd == "scan":
        scan(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        score(Path(sys.argv[2]))
