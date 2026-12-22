"""Spent-data probe (PLAN §4): engine 4 with and without the index on presence4 test3 + presence5 test4.

  probe_spent.py WORK6 [--jobs J]

Offline. Every file is decided once per condition (true source present / absent) with all candidates checked;
the grid is applied to those checks. `--check` re-decides some files with core.decide and compares.
Absent: the true source and every source with the same name once a trailing version is cut are hidden from the
package map and from the index, so any name given is false.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import re
import sys
from dataclasses import replace
from fractions import Fraction
from itertools import product
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "evaluations"), str(REPO / "src")]
import openworld_round as R                                              # noqa: E402
from binsbom.openworld import core, hosts                                # noqa: E402
from binsbom.openworld.engine import Unavailable, UpstreamLiterals       # noqa: E402
from binsbom.openworld.strindex import StringIndex                       # noqa: E402
from devsecops.openworld_presence import GO_BACKGROUND                   # noqa: E402

W4, W5 = (Path.home() / "work" / f"presence{n}_work" for n in (4, 5))
GRID = list(product((8, 12, 16), (Fraction(3, 2), Fraction(2), Fraction(3))))
E4 = core.ENGINES[4]
OPEN = core.IndexRule(E4.params.theta, Fraction(0))                      # admits what corroboration accepts
G = {}


def stem(s: str) -> str:
    return re.sub(r"[-.]?\d[\d.]*$", "", s) or s


class Hidden:
    def __init__(self, sources, truth=None):
        self.s, self.st = sources, stem(truth) if truth else None

    def gone(self, name):
        return self.st is not None and stem(name) == self.st

    def map_token(self, t):
        return {x for x in self.s.map_token(t) if not self.gone(x)}


class View:
    def __init__(self, index, hidden):
        self.i, self.h = index, hidden

    def rank(self, strings, top):
        return self.i.rank(strings, top, self.h.gone)


def literals(kind):
    dirs = [W5 / "literals_go"] if kind == "go" else [G["work"] / "literals3", W5 / "literals3", W4 / "literals3"]
    readers = [UpstreamLiterals(None, None, cache_dir=d) for d in dirs]

    def get(source):
        for d, r in zip(dirs, readers):
            if (d / (source + ".lits")).exists():
                v = r._cached(source)
                if isinstance(v, Unavailable):
                    raise v
                return v
        raise Unavailable("download-failed", source)
    return get


def pick(d, f, theta=None, margin=None):
    """Top-1 from the checks; theta None = engine 4 (index candidates ignored)."""
    if f.blob:
        return d.top_b
    out = hosts.excluded(f.exports, f.imports)
    checks = d.checks if theta else [c for c in d.checks if c.candidate.rule != "index"]
    ok = []
    for i, c in enumerate(checks):
        if c.status != "accepted" or c.candidate.source in out:
            continue
        if c.candidate.rule == "index":
            rival = max((o.weight for o in checks if o is not c), default=0)
            if c.weight < theta or c.weight < margin * rival:
                continue
        ok.append((c.weight, -i, c.candidate.source))
    return max(ok)[2] if ok else None


def one(job):
    work, ident, truth, check = job
    f = core.facts((work / "sample" / "samples" / f"{ident}.elf").read_bytes(), with_go=True)
    row = {"round": work.name, "id": ident, "truth": truth}
    for cond in ("present", "absent"):
        h = Hidden(G["sources"], truth if cond == "absent" else None)
        ix = View(G["index"], h)

        def run(cfg):
            return core.decide(f, cfg, h, G["lits"], G["df"], G["generic"], G["golits"], G["gobg"], ix)
        d = run(replace(E4, index=OPEN))
        row[cond] = {"e4": pick(d, f), **{f"{t}/{float(m)}": pick(d, f, t, m) for t, m in GRID}}
        row[cond + "_checks"] = [[c.candidate.source, c.candidate.rule, c.status, len(c.matched), float(c.weight)]
                                 for c in d.checks]
        if check:
            row["check_ok"] = row.get("check_ok", True) and run(E4).top_b == row[cond]["e4"] and all(
                run(replace(E4, index=core.IndexRule(Fraction(t), m))).top_b == row[cond][f"{t}/{float(m)}"]
                for t, m in GRID)
    return row


def summary(rows):
    n = len(rows)
    base = [r["present"]["e4"] == r["truth"] for r in rows]
    out = []
    for k in rows[0]["present"]:
        named = [r["present"][k] for r in rows]
        right = [r["present"][k] == r["truth"] for r in rows]
        out.append({"system": k, "right": sum(right), "named": sum(x is not None for x in named),
                    "gain_pt": round(100 * (sum(right) - sum(base)) / n, 2),
                    "gained": sum(a and not b for a, b in zip(right, base)),
                    "lost": sum(b and not a for a, b in zip(right, base)),
                    "precision": round(100 * sum(right) / max(1, sum(x is not None for x in named)), 2),
                    "absent_named_pct": round(100 * sum(r["absent"][k] is not None for r in rows) / n, 2)})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("work", type=Path)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--check", type=int, default=20, help="files re-decided with core.decide")
    a = ap.parse_args()
    ctx = R.H.Ctx(W5, W5 / "debian-archive-keyring.gpg")
    G.update(work=a.work, sources=ctx.sources, index=StringIndex.load(a.work / "index.bin"))
    G.update(lits=literals("v3"), golits=literals("go"), df=R.H.DfTable.load(W5 / "background" / "df.bin"),
             generic=R.H3.load_generic(W5), gobg=R.GoBackground.load(GO_BACKGROUND))
    jobs = []
    for w in (W4, W5):
        for i, t in sorted(json.loads((w / "sample" / "truth_test.json").read_text()).items()):
            jobs.append((w, i, t))
    jobs = jobs[::max(1, len(jobs) // a.limit)] if a.limit else jobs
    step = max(1, len(jobs) // a.check)
    with mp.get_context("fork").Pool(a.jobs) as pool:
        rows = list(pool.imap(one, [(*j, n % step == 0) for n, j in enumerate(jobs)], chunksize=4))
    (a.work / "probe_rows.json").write_text(json.dumps(rows))
    checked = [r["check_ok"] for r in rows if "check_ok" in r]
    print(f"{len(rows)} files; core.decide agrees on {sum(checked)} of {len(checked)} re-decided")
    rec = {r["v4"]["id"]: r["v4"]["top_b"] for r in map(json.loads, open(W5 / "run_test4.jsonl"))}
    diff = [r["id"] for r in rows if r["round"] == W5.name and rec[r["id"]] != r["present"]["e4"]]
    print("engine 4 differs from the recorded test4 run:", diff)
    for name in (W4.name, W5.name, None):
        part = [r for r in rows if name in (None, r["round"])]
        print(name or "both")
        for s in summary(part):
            print("  ", s)


if __name__ == "__main__":
    main()
