"""Spent-data probe of the share rule (PROBE.md, rev2): choose on presence4 test3, check once on presence5 test4.

  probe_share.py WORK6 [--jobs J] [--check N]

Reads probe_rows.json (every candidate already checked, by probe_spent.py) and adds each index candidate's share.
`--check` re-decides N files per round with core.decide at the chosen point and compares.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
from dataclasses import replace
from fractions import Fraction
from itertools import product
from pathlib import Path

import probe_spent as P
from probe_spent import E4, G, W4, W5, Hidden, R, StringIndex, View, core, hosts

GRID = list(product((8, 16), (2, 3), (Fraction(n, 10) for n in (0, 1, 2, 3, 4))))   # share 0 = no share rule, shown only
MAX_ABSENT_CHOOSE, MAX_ABSENT, MIN_PRECISION, MIN_GAIN = 12, 15, 93, 5
name = lambda p: f"{p[0]}/{p[1]}/{float(p[2])}"                           # noqa: E731


class ShareView(View):
    def share(self, strings, source):
        return self.i.share(strings, source)                              # hidden-only strings stay unexplained


def pick(checks, shares, out, point):
    """checks: [source, rule, status, matched, weight] as probe_spent wrote them."""
    ok = []
    for i, (src, rule, status, _, w) in enumerate(checks):
        if status != "accepted" or src in out:
            continue
        if rule == "index":
            rival = max((o[4] for j, o in enumerate(checks) if j != i), default=0)
            if w < point[0] - 1e-9 or w < point[1] * rival - 1e-9 or shares[src] < point[2]:
                continue
        ok.append((w, -i, src))
    return max(ok)[2] if ok else None


def facts(r):
    return core.facts((G["dirs"][r["round"]] / "sample" / "samples" / f"{r['id']}.elf").read_bytes(), with_go=True)


def one(r):
    f = facts(r)
    out = hosts.excluded(f.exports, f.imports)
    row = {k: r[k] for k in ("round", "id", "truth")}
    for cond in ("present", "absent"):
        ch = r[cond + "_checks"]
        sh = {c[0]: G["index"].share(f.strings, c[0]) for c in ch if c[1] == "index" and c[2] == "accepted"}
        row[cond] = {"e4": r[cond]["e4"], **{name(p): r[cond]["e4"] if f.blob else pick(ch, sh, out, p) for p in GRID}}
        row[cond + "_shares"] = {k: float(v) for k, v in sh.items()}
    return row


def recheck(job):
    r, row, p = job
    f = facts(r)
    cfg = replace(E4, index=core.IndexRule(Fraction(p[0]), Fraction(p[1]), share=p[2]))
    for cond in ("present", "absent"):
        h = Hidden(G["sources"], r["truth"] if cond == "absent" else None)
        d = core.decide(f, cfg, h, G["lits"], G["df"], G["generic"], G["golits"], G["gobg"], ShareView(G["index"], h))
        if d.top_b != row[cond][name(p)]:
            return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("work", type=Path)
    ap.add_argument("--jobs", type=int, default=7)
    ap.add_argument("--check", type=int, default=40)
    a = ap.parse_args()
    rows = json.loads((a.work / "probe_rows.json").read_text())
    ctx = R.H.Ctx(W5, W5 / "debian-archive-keyring.gpg")
    G["work"] = a.work
    G.update(sources=ctx.sources, index=StringIndex.load(a.work / "index.bin"),
             dirs={w.name: w for w in (W4, W5)}, lits=P.literals("v3"), golits=P.literals("go"),
             df=R.H.DfTable.load(W5 / "background" / "df.bin"), generic=R.H3.load_generic(W5),
             gobg=R.GoBackground.load(P.GO_BACKGROUND))
    with mp.get_context("fork").Pool(a.jobs) as pool:
        new = pool.map(one, rows, chunksize=4)
        (a.work / "share_rows.json").write_text(json.dumps(new))
        for r, n in zip(rows, new):                                       # share 0 must repeat the first probe
            for t, m in product((8, 16), (2, 3)):
                for c in ("present", "absent"):
                    assert n[c][f"{t}/{m}/0.0"] == r[c][f"{t}/{float(m)}"], (r["id"], c, t, m)
        first = [r for r in new if r["round"] == W4.name]
        table = {s["system"]: s for s in P.summary(first)}
        print("test3 (choose)")
        for s in table.values():
            print("  ", s)
        fit = [p for p in GRID if p[2] and table[name(p)]["absent_named_pct"] <= MAX_ABSENT_CHOOSE
               and table[name(p)]["precision"] >= MIN_PRECISION]
        if not fit:
            print("no point fits on test3: stop")
            return
        best = max(fit, key=lambda p: (table[name(p)]["right"], -table[name(p)]["absent_named_pct"], p))
        print("chosen:", name(best))
        s = next(s for s in P.summary([r for r in new if r["round"] == W5.name]) if s["system"] == name(best))
        passed = (s["absent_named_pct"] <= MAX_ABSENT and s["precision"] >= MIN_PRECISION and s["gain_pt"] >= MIN_GAIN)
        print("test4 (check, chosen point only)\n  ", s, "\n  ", "PASS" if passed else "FAIL")
        step = max(1, len(rows) // a.check)
        got = pool.map(recheck, [(r, n, best) for r, n in list(zip(rows, new))[::step]], chunksize=1)
        print(f"core.decide agrees on {sum(got)} of {len(got)}")


if __name__ == "__main__":
    main()
