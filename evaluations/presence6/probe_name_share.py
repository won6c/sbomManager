"""Last spent-data probe (PROBE.md, "Next step" and its rev2): the share rule on string-proposed candidates.

  probe_name_share.py WORK6 [--jobs J] [--check N]

Index rule fixed at theta 8, margin 3, share 0.3. Chooses w on presence4 test3, looks at presence5 test4 once.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
from dataclasses import replace
from fractions import Fraction
from pathlib import Path

import probe_spent as P
from probe_share import ShareView, facts
from probe_spent import E4, G, W4, W5, Hidden, R, StringIndex, core, hosts

INDEX = core.IndexRule(Fraction(8), Fraction(3), share=Fraction(3, 10))
GRID = [Fraction(0), Fraction(1, 20), Fraction(1, 10), Fraction(1, 5), Fraction(3, 10)]     # 0 = shown only
MAX_ABSENT_CHOOSE, MAX_ABSENT, MIN_PRECISION, MIN_GAIN = 10, 12, 93, 5


def name(w):
    return f"w{float(w)}"


def pick(checks, shares, out, w):
    """checks: [source, rule, status, matched, weight] as probe_spent wrote them."""
    ok = []
    for i, (src, rule, status, _, weight) in enumerate(checks):
        if status != "accepted" or src in out:
            continue
        if rule == "index":
            rival = max((o[4] for j, o in enumerate(checks) if j != i), default=0)
            if weight < INDEX.theta - 1e-9 or weight < INDEX.margin * rival - 1e-9 or shares[src] < INDEX.share:
                continue
        if rule in core.STRING_RULES and shares[src] < w:
            continue
        ok.append((weight, -i, src))
    return max(ok)[2] if ok else None


def one(r):
    f = facts(r)
    out = hosts.excluded(f.exports, f.imports)
    row = {k: r[k] for k in ("round", "id", "truth")}
    for cond in ("present", "absent"):
        ch = r[cond + "_checks"]
        sh = {} if f.blob else {c[0]: G["index"].share(f.strings, c[0]) for c in ch if c[2] == "accepted"}
        row[cond] = {"e4": r[cond]["e4"], **{name(w): r[cond]["e4"] if f.blob else pick(ch, sh, out, w) for w in GRID}}
        row[cond + "_shares"] = {k: float(v) for k, v in sh.items()}
    return row


def recheck(job):
    r, row, w = job
    f = facts(r)
    cfg = replace(E4, index=INDEX, name_share=w)
    for cond in ("present", "absent"):
        h = Hidden(G["sources"], r["truth"] if cond == "absent" else None)
        d = core.decide(f, cfg, h, G["lits"], G["df"], G["generic"], G["golits"], G["gobg"], ShareView(G["index"], h))
        if d.top_b != row[cond][name(w)]:
            return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("work", type=Path)
    ap.add_argument("--jobs", type=int, default=7)
    ap.add_argument("--check", type=int, default=40)
    a = ap.parse_args()
    rows = json.loads((a.work / "probe_rows.json").read_text())
    before = {(r["round"], r["id"]): r for r in json.loads((a.work / "share_rows.json").read_text())}
    ctx = R.H.Ctx(W5, W5 / "debian-archive-keyring.gpg")
    G["work"] = a.work
    G.update(sources=ctx.sources, index=StringIndex.load(a.work / "index.bin"),
             dirs={w.name: w for w in (W4, W5)}, lits=P.literals("v3"), golits=P.literals("go"),
             df=R.H.DfTable.load(W5 / "background" / "df.bin"), generic=R.H3.load_generic(W5),
             gobg=R.GoBackground.load(P.GO_BACKGROUND))
    with mp.get_context("fork").Pool(a.jobs) as pool:
        new = pool.map(one, rows, chunksize=4)
        (a.work / "name_share_rows.json").write_text(json.dumps(new))
        for n in new:                                                     # w = 0 must repeat the share probe
            for c in ("present", "absent"):
                assert n[c]["w0.0"] == before[n["round"], n["id"]][c]["8/3/0.3"], (n["id"], c)
        table = {s["system"]: s for s in P.summary([r for r in new if r["round"] == W4.name])}
        print("test3 (choose)")
        for s in table.values():
            print("  ", s)
        fit = [w for w in GRID if w and table[name(w)]["absent_named_pct"] <= MAX_ABSENT_CHOOSE
               and table[name(w)]["precision"] >= MIN_PRECISION]
        if not fit:
            print("no point fits on test3: stop")
            return
        best = max(fit, key=lambda w: (table[name(w)]["right"], -table[name(w)]["absent_named_pct"], w))
        print("chosen:", name(best))
        s = next(s for s in P.summary([r for r in new if r["round"] == W5.name]) if s["system"] == name(best))
        ok = s["absent_named_pct"] <= MAX_ABSENT and s["precision"] >= MIN_PRECISION and s["gain_pt"] >= MIN_GAIN
        print("test4 (check, chosen point only)\n  ", s, "\n  ", "PASS" if ok else "FAIL")
        step = max(1, len(rows) // a.check)
        got = pool.map(recheck, [(r, n, best) for r, n in list(zip(rows, new))[::step]], chunksize=1)
        print(f"core.decide agrees on {sum(got)} of {len(got)}")


if __name__ == "__main__":
    main()
