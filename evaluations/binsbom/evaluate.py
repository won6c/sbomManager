"""Score binsbom against cve-bin-tool on the Docker-built corpus.

usage: python evaluations/binsbom/evaluate.py <corpus_out> [--out evaluations/binsbom]

Ground truth per binary: the zlib version it was built from, and the function
symbols the linker kept (nm on the unstripped build). A CVE is truly present
when the version is in the NVD range AND every function the fix touched is
linked. Both tools are scored against that.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from binsbom import db as dbmod                     # noqa: E402
from binsbom.identify import identify, load_cves, verdicts   # noqa: E402
from binsbom.versions import in_range               # noqa: E402

PROFILES = ["gcc-O2", "gcc-Os", "clang-O2"]
FLAGGED = {"affected", "affected_unverified", "uncertain"}


def truth_cves(cves, version, syms):
    return {c["id"] for c in cves["cves"]
            if in_range(version, c["range"]) and not c.get("outside_library")
            and all(f in syms for f in c["requires_all"])}


def baseline(path, cves):
    """cve-bin-tool 3.4: its own strings pass + its zlib checker, then every
    CVE whose NVD range contains the reported version."""
    from cve_bin_tool.checkers.zlib import ZlibChecker
    from cve_bin_tool.strings import Strings
    r = ZlibChecker().get_version(Strings(path).parse(), path)
    v = r.get("version") if r else None
    if not v:
        return None, set()
    if v == "UNKNOWN":
        return [], set()
    return [v], {c["id"] for c in cves["cves"] if in_range(v, c["range"])}


def ours(path, entries, cves):
    ids = [i for i in identify(path, entries) if i.library == "zlib"]
    if not ids:
        return None, set(), None
    i = ids[0]
    flagged = {v.cve for v in verdicts(i, cves) if v.state in FLAGGED}
    return i.versions, flagged, i.method


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus"); ap.add_argument("--out", default=str(Path(__file__).parent))
    a = ap.parse_args()
    corpus = Path(a.corpus)
    cves = load_cves("zlib")
    rows = [json.loads(l) for l in (corpus / "manifest.jsonl").read_text().splitlines()]

    full = dbmod.build(str(corpus / "lib"), "zlib")
    held_out = {p: dbmod.patterns(dbmod.build(str(corpus / "lib"), "zlib",
                                              [q for q in PROFILES if q != p]))
                for p in PROFILES}
    full_entries = dbmod.patterns(full)

    records = []
    for r in rows:
        path = str(corpus / r["path"])
        syms = set((corpus / r["symbols"]).read_text().split()) if r["symbols"] else set()
        truth = truth_cves(cves, r["version"], syms) if r["version"] else set()
        bv, bf = baseline(path, cves)
        ov, of, om = ours(path, full_entries, cves)
        ho = held_out.get(r["toolchain"], full_entries)
        hv, hf, hm = ours(path, ho, cves)
        records.append({**r, "truth": sorted(truth),
                        "baseline": {"versions": bv, "flagged": sorted(bf)},
                        "ours": {"versions": ov, "flagged": sorted(of), "method": om},
                        "ours_heldout": {"versions": hv, "flagged": sorted(hf), "method": hm}})

    out = Path(a.out)
    (out / "results.jsonl").write_text("\n".join(json.dumps(x) for x in records) + "\n")
    (out / "RESULTS.md").write_text(report(records))
    print(report(records))


def score(recs, tool):
    n = len(recs)
    det = sum(r[tool]["versions"] is not None for r in recs)
    exact = sum(r[tool]["versions"] == [r["version"]] for r in recs)
    contains = sum(bool(r[tool]["versions"]) and r["version"] in r[tool]["versions"] for r in recs)
    wrong = sum(bool(r[tool]["versions"]) and r["version"] not in r[tool]["versions"] for r in recs)
    tp = fp = fn = 0
    for r in recs:
        t, f = set(r["truth"]), set(r[tool]["flagged"])
        tp += len(t & f); fp += len(f - t); fn += len(t - f)
    return dict(n=n, det=det, exact=exact, contains=contains, wrong=wrong, tp=tp, fp=fp, fn=fn)


def report(records):
    tools = [("baseline", "cve-bin-tool 3.4"), ("ours", "binsbom"),
             ("ours_heldout", "binsbom, toolchain held out")]
    pos = [r for r in records if r["version"]]
    neg = [r for r in records if not r["version"]]
    groups = defaultdict(list)
    for r in pos:
        groups[(r["link"], r["variant"])].append(r)
    groups[("all", "all")] = pos
    lines = [
        "# binsbom vs cve-bin-tool: zlib in static ELF",
        "",
        f"{len(pos)} binaries = 6 zlib versions x 3 toolchains x 3 apps x 2 link modes x 3 variants,",
        f"plus {len(neg)} negative controls with no zlib (busybox, libdeflate, hello, xz, bzip2; plain and stripped).",
        "Truth: built version + linked functions (`nm` on the unstripped build).",
        "A CVE counts as truly present only when the version is in the NVD range and every",
        "function the fix touched is linked. FP = flagged but not present; FN = present but not flagged.",
        "\"toolchain held out\" = fingerprint DB built without the target's compiler/flags.",
        "",
        "| link | variant | tool | detected | version exact | version in set | version wrong | CVE TP | CVE FP | CVE FN |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for (link, var), recs in sorted(groups.items(), key=lambda kv: (kv[0][0] == "all", kv[0])):
        for key, label in tools:
            s = score(recs, key)
            lines.append(f"| {link} | {var} | {label} | {s['det']}/{s['n']} | {s['exact']} | "
                         f"{s['contains']} | {s['wrong']} | {s['tp']} | {s['fp']} | {s['fn']} |")
    lines += ["", "## How binsbom identified zlib (positives)", "",
              "| DB | fingerprint (code) | data tables only | banner string only | not found |",
              "|---|---|---|---|---|"]
    for key, label in tools[1:]:
        m = Counter(r[key]["method"] for r in pos)
        lines.append(f"| {label} | {m['fingerprint']} | {m['data']} | {m['string']} | {m[None]} |")
    lines += ["", "## Negative controls: zlib reported where there is none", "",
              "| binary | cve-bin-tool 3.4 | binsbom | binsbom, held out |", "|---|---|---|---|"]
    for r in neg:
        cell = lambda k: ("zlib " + ",".join(r[k]["versions"] or ["?"])) if r[k]["versions"] is not None else "-"
        lines.append(f"| {r['path']} | {cell('baseline')} | {cell('ours')} | {cell('ours_heldout')} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
