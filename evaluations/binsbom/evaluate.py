"""Score binsbom against cve-bin-tool on the Docker-built corpus.

usage: python evaluations/binsbom/evaluate.py <corpus_out> [--out evaluations/binsbom]

Ground truth per binary: the library and version it was built from, and the
function symbols the linker kept (nm on the unstripped build). A CVE is truly
present when the version is in the NVD range AND the functions the fix touched
are linked. Both tools are scored against that. One fingerprint DB covers all
libraries, so reporting the wrong library is counted too.
"""
from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from binsbom import db as dbmod                              # noqa: E402
from binsbom.identify import identify, load_cves, verdicts   # noqa: E402
from binsbom.versions import in_ranges                       # noqa: E402

# One corpus/libs/<library>/meta.json per library: its cve-bin-tool checker
# and the releases removed from the DB in the "release held out" run (is a
# release the DB has never seen reported honestly, or is the patched function
# declared absent?).
_META = [json.loads(p.read_text()) for p in
         sorted((Path(__file__).parent / "corpus" / "libs").glob("*/meta.json"))]
LIBRARIES = [m["library"] for m in _META]
PROFILES = ["gcc-O2", "gcc-Os", "clang-O2"]
HELD_OUT_VERSIONS = {(m["library"], v) for m in _META for v in m["held_out"]}
FLAGGED = {"affected", "affected_unverified", "uncertain"}
CHECKERS = {m["library"]: tuple(m["checker"]) for m in _META}

def truly_present(c, version, syms):
    if c.get("outside_library") or not in_ranges(version, c["ranges"]):
        return False
    ok = all(f in syms for f in c.get("requires_all", []))
    if c.get("requires_any"):
        ok = ok and any(f in syms for f in c["requires_any"])
    return ok


_BASELINE_CACHE = Path(__file__).parent / ".baseline_cache.json"


def baseline(path, cves, cache):
    """cve-bin-tool 3.4: its strings pass + each library checker, then every
    CVE whose NVD range contains the reported version. Cached by file hash."""
    h = _bkey(path)
    if h not in cache:
        cache[h] = _baseline(path, cves)
    return cache[h]


def _baseline(path, cves):
    from cve_bin_tool.strings import Strings
    lines = Strings(path).parse()
    out = {}
    for lib, (mod, cls) in CHECKERS.items():
        r = getattr(importlib.import_module(mod), cls)().get_version(lines, path)
        v = r.get("version") if r else None
        if not v:
            continue
        if v == "UNKNOWN":
            out[lib] = {"versions": [], "flagged": []}
        else:
            out[lib] = {"versions": [v], "flagged": sorted(
                c["id"] for c in cves[lib]["cves"] if in_ranges(v, c["ranges"]))}
    return out


def ours(path, entries, cves):
    out = {}
    for i in identify(path, entries):
        flagged = sorted(v.cve for v in verdicts(i, cves[i.library]) if v.state in FLAGGED)
        out[i.library] = {"versions": i.versions, "flagged": flagged, "method": i.method}
    return out


_PER_PROFILE: dict = {}


def without_version(entries, lib, version):
    """The DB as if `version` of `lib` had never been fingerprinted."""
    out = []
    for p, e in entries:
        if e["library"] == lib and version in e["versions"]:
            vs = [v for v in e["versions"] if v != version]
            if not vs:
                continue
            e = {**e, "versions": vs}
        out.append((p, e))
    return out


def build_db(corpus, profiles=None):
    """Each (library, profile) is fingerprinted once and reused across DBs."""
    parts = []
    for lib in LIBRARIES:
        for p in profiles or PROFILES:
            if (lib, p) not in _PER_PROFILE:
                _PER_PROFILE[(lib, p)] = dbmod.mark_generic(
                    dbmod.build(str(corpus / "lib" / lib), lib, [p]),
                    sorted(str(b) for b in (corpus / "background").glob("*.a")))
            parts.append(_PER_PROFILE[(lib, p)])
    return dbmod.patterns(dbmod.merge(*parts))


# Set in main() before the worker processes fork, so the DBs and their
# search indexes are shared copy-on-write instead of rebuilt per worker.
_G: dict = {}


def _row(r):
    corpus, cves, full, held_out = _G["corpus"], _G["cves"], _G["full"], _G["held_out"]
    path = str(corpus / r["path"])
    syms = set((corpus / r["symbols"]).read_text().split()) if r["symbols"] else set()
    truth = ({c["id"] for c in cves[r["library"]]["cves"] if truly_present(c, r["version"], syms)}
             if r["version"] else set())
    cache = {}
    if r["_bkey"] in _G["cache"]:
        cache[r["_bkey"]] = _G["cache"][r["_bkey"]]
    base = baseline(path, cves, cache)
    rec = {k: v for k, v in r.items() if k != "_bkey"}
    return {**rec, "truth": sorted(truth), "baseline": base,
            "ours": ours(path, full, cves),
            "ours_heldout": ours(path, held_out.get(r["toolchain"], full), cves)}, cache


def _heldver(lv):
    db = without_version(_G["full"], *lv)
    return lv, {r["path"]: ours(str(_G["corpus"] / r["path"]), db, _G["cves"])
                for r in _G["rows"] if (r["library"], r["version"]) == lv}


def _bkey(path):
    import hashlib
    return hashlib.sha256(open(path, "rb").read()).hexdigest() + ":" + ",".join(sorted(CHECKERS))


def main():
    import multiprocessing as mp
    from binsbom import matcher
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus"); ap.add_argument("--out", default=str(Path(__file__).parent))
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args()
    corpus = Path(a.corpus)
    cves = {lib: load_cves(lib) for lib in LIBRARIES}
    rows = [json.loads(l) for l in (corpus / "manifest.jsonl").read_text().splitlines()]

    full = build_db(corpus)
    held_out = {p: build_db(corpus, [q for q in PROFILES if q != p]) for p in PROFILES}
    for db in (full, *held_out.values()):
        matcher._indexes(db)          # build once, before forking
    print(f"DB: {len(full)} patterns", file=sys.stderr)

    cache = json.loads(_BASELINE_CACHE.read_text()) if _BASELINE_CACHE.exists() else {}
    for r in rows:
        r["_bkey"] = _bkey(str(corpus / r["path"]))
    _G.update(corpus=corpus, cves=cves, full=full, held_out=held_out, rows=rows, cache=cache)

    # import every checker once here: some build a cache on first import
    # (sqlite downloads its SQLITE_SOURCE_ID map), which workers must not race on
    for mod, _ in CHECKERS.values():
        importlib.import_module(mod)
    ctx = mp.get_context("fork")
    records = []
    with ctx.Pool(a.jobs) as pool:
        for n, (rec, c) in enumerate(pool.imap(_row, rows, chunksize=8)):
            records.append(rec); cache.update(c)
            if n % 200 == 0:
                print(f"{n}/{len(rows)}", file=sys.stderr)
        # release held out: one DB per (library, release), built in its worker
        by_path = {r["path"]: r for r in records}
        for lv, res in pool.imap_unordered(_heldver, sorted(HELD_OUT_VERSIONS)):
            for path, v in res.items():
                by_path[path]["ours_heldver"] = v
            print(f"held out {lv}", file=sys.stderr)

    _BASELINE_CACHE.write_text(json.dumps(cache))
    out = Path(a.out)
    (out / "results.jsonl").write_text("\n".join(json.dumps(x) for x in records) + "\n")
    (out / "RESULTS.md").write_text(report(records, cves))
    print(report(records, cves))

TOOLS = [("baseline", "cve-bin-tool 3.4"), ("ours", "binsbom"),
         ("ours_heldout", "binsbom, toolchain held out")]


def score(recs, tool):
    s = Counter(n=len(recs))
    for r in recs:
        got = r[tool].get(r["library"])
        if got is not None:
            s["det"] += 1
            s["exact"] += got["versions"] == [r["version"]]
            s["contains"] += r["version"] in got["versions"]
            s["wrong"] += bool(got["versions"]) and r["version"] not in got["versions"]
        t, f = set(r["truth"]), set(got["flagged"]) if got else set()
        s["tp"] += len(t & f); s["fp"] += len(f - t); s["fn"] += len(t - f)
        s["other"] += sum(1 for lib in r[tool] if lib != r["library"])
    return s


def table(groups, header):
    lines = [header, "",
             "| library | link | variant | tool | detected | version exact | version in set | "
             "version wrong | CVE TP | CVE FP | CVE FN | other library reported |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for (lib, link, var), recs in groups:
        for key, label in TOOLS:
            s = score(recs, key)
            lines.append(f"| {lib} | {link} | {var} | {label} | {s['det']}/{s['n']} | {s['exact']} | "
                         f"{s['contains']} | {s['wrong']} | {s['tp']} | {s['fp']} | {s['fn']} | {s['other']} |")
    return lines


def report(records, cves):
    pos = [r for r in records if r["version"]]
    neg = [r for r in records if not r["version"]]
    by_lib = defaultdict(list)
    detail = defaultdict(list)
    for r in pos:
        by_lib[r["library"]].append(r)
        detail[(r["library"], r["link"], r["variant"])].append(r)
    lines = [
        "# binsbom vs cve-bin-tool: libraries in static ELF",
        "",
        f"{len(pos)} binaries = {len(by_lib)} libraries x 6 versions x 3 toolchains x 3 apps x 2 link modes x 3 variants,",
        f"plus {len(neg)} negative controls with none of the libraries (busybox, libdeflate, hello, xz, bzip2, OpenSSL).",
        "Libraries: " + ", ".join(by_lib) + ". Every library's binaries are also negatives for the other libraries",
        "(\"other library reported\").",
        "Patterns that also occur in background libraries (libgcrypt, nettle, hogweed, libsodium, wolfSSL; disjoint",
        "from the negatives) are marked generic and never identify a library.",
        "Truth: built version + linked functions (`nm` on the unstripped build).",
        "A CVE counts as truly present only when the version is in the NVD range and the",
        "functions the fix touched are linked. FP = flagged but not present; FN = present but not flagged.",
        "\"toolchain held out\" = fingerprint DB built without the target's compiler/flags.",
        "",
    ]
    lines += table([((lib, "all", "all"), recs) for lib, recs in by_lib.items()] +
                   [(("all", "all", "all"), pos)], "## Summary")
    lines += [""] + table(sorted(detail.items()), "## By condition")
    hv = [r for r in pos if "ours_heldver" in r]
    lines += ["", "## Release held out of the DB", "",
              "Binaries of " + ", ".join(f"{l} {v}" for l, v in sorted(HELD_OUT_VERSIONS)) +
              ", scanned with a DB that has every other release and toolchain.", "",
              "| library | tool | detected | version in set | CVE TP | CVE FP | CVE FN |", "|---|---|---|---|---|---|---|"]
    for lib in LIBRARIES:
        recs = [r for r in hv if r["library"] == lib]
        for k, label in (("baseline", "cve-bin-tool 3.4"), ("ours", "binsbom, release in DB"),
                         ("ours_heldver", "binsbom, release held out")):
            s_ = score(recs, k)
            lines.append(f"| {lib} | {label} | {s_['det']}/{s_['n']} | {s_['contains']} | "
                         f"{s_['tp']} | {s_['fp']} | {s_['fn']} |")
    lines += ["", "## How binsbom identified the library (positives)", "",
              "| library | DB | fingerprint (code) | data tables only | banner string only | not found |",
              "|---|---|---|---|---|---|"]
    for lib, recs in by_lib.items():
        for key, label in TOOLS[1:]:
            m = Counter((r[key].get(lib) or {}).get("method") for r in recs)
            lines.append(f"| {lib} | {label} | {m['fingerprint']} | {m['data']} | {m['string']} | {m[None]} |")
    lines += ["", "## Per CVE (all positives): flagged by each tool vs truly present", "",
              "| library | CVE | truly present | cve-bin-tool flagged (FP) | binsbom flagged (FP) | held out flagged (FP) |",
              "|---|---|---|---|---|---|"]
    for lib, recs in by_lib.items():
        for c in cves[lib]["cves"]:
            t = sum(c["id"] in r["truth"] for r in recs)
            cells = []
            for key, _ in TOOLS:
                f = sum(c["id"] in (r[key].get(lib) or {}).get("flagged", []) for r in recs)
                fp = sum(c["id"] in (r[key].get(lib) or {}).get("flagged", []) and c["id"] not in r["truth"]
                         for r in recs)
                cells.append(f"{f} ({fp})")
            lines.append(f"| {lib} | {c['id']} | {t} | " + " | ".join(cells) + " |")
    lines += ["", "## Negative controls: anything reported where neither library is present", "",
              "| binary | cve-bin-tool 3.4 | binsbom | binsbom, held out |", "|---|---|---|---|"]
    for r in neg:
        def cell(k):
            return ", ".join(f"{lib} {','.join(x['versions']) or '?'}" for lib, x in r[k].items()) or "-"
        lines.append(f"| {r['path']} | {cell('baseline')} | {cell('ours')} | {cell('ours_heldout')} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
