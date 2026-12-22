"""Engine 5 from the pack against engine 5 from the literal sets, on spent files (test4, test5). Offline.

  pack_equivalence.py WORK PACK [--jobs J]

Compares every candidate's status, matched strings, weight and |V|, and the file's names, reasons and residue. A
second pass gives the pack no fallback and lists the files whose answer changes.
"""
from __future__ import annotations

import argparse
import collections
import json
import multiprocessing as mp
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / "evaluations"), str(REPO / "src")]
import openworld_round as R                                               # noqa: E402
from binsbom.openworld import core                                        # noqa: E402
from binsbom.openworld.corroborate import Unavailable                     # noqa: E402
from binsbom.openworld.engine import UpstreamLiterals                     # noqa: E402
from binsbom.openworld.pack import GO_FILE, Pack                          # noqa: E402

SAMPLES = [Path.home() / "work" / f"presence{n}_work" / "sample" for n in (5, 6)]
G = {}


def cached(d: Path):
    reader = UpstreamLiterals(None, None, cache_dir=d)

    def get(source):
        if not (d / (source + ".lits")).exists():
            raise Unavailable("download-failed", source)
        got = reader._cached(source)
        if isinstance(got, Unavailable):
            raise got
        return got
    return get


def facts_of(d) -> dict:
    return {"names": (d.top_a, d.top_b, d.unconfirmed), "reasons": (d.abstain_a, d.abstain_b), "residue": d.residue,
            "candidates": [(c.source, c.rule, c.token) for c in d.candidates],
            "checks": [(c.candidate.source, c.status, c.matched, c.weight, len(c.v)) for c in d.checks]}


def one(job):
    sample, ident = job
    f = core.facts((sample / "samples" / f"{ident}.elf").read_bytes(), with_go=True)
    pack, cfg = G["pack"], core.ENGINES[5]

    def fallback(source):
        try:
            return pack.literals_for(source)
        except Unavailable as e:
            if e.reason != "not-indexed":
                raise
            return G["lits"](source)

    def no_go(source):
        raise Unavailable(GO_FILE, source)
    t0 = time.perf_counter()
    a = core.decide(f, cfg, G["sources"], G["lits"], G["df"], G["generic"], G["go"], G["gobg"], G["index"])
    t1 = time.perf_counter()
    b = core.decide(f, cfg, pack.sources, fallback, pack.df, pack.generic, G["go"], G["gobg"], pack.index)
    t2 = time.perf_counter()
    c = core.decide(f, cfg, pack.sources, pack.literals_for, pack.df, pack.generic, no_go, G["gobg"], pack.index)
    fa, fb = facts_of(a), facts_of(b)
    return {"id": ident, "diff": [k for k in fa if fa[k] != fb[k]], "go": bool(f.blob), "full": a.top_b, "alone": c.top_b,
            "missing": [x.candidate.source for x in a.checks if x.status == "download-failed"],
            "outside": [x.candidate.source for x in c.checks if x.status == "not-indexed"],
            "seconds": (t1 - t0, t2 - t1)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("work", type=Path)
    ap.add_argument("pack", type=Path)
    ap.add_argument("--jobs", type=int, default=6)
    a = ap.parse_args()
    ctx = R.H.Ctx(a.work, a.work / "debian-archive-keyring.gpg")
    pv = R.Providers(ctx, a.work)
    G.update(sources=ctx.sources, lits=cached(a.work / "literals3"), go=cached(a.work / "literals_go"), df=pv.df,
             generic=pv.generic, gobg=pv.gobg, index=pv.index, pack=Pack.load(a.pack))
    truth, jobs = {}, []
    for s in SAMPLES:
        t = json.loads((s / "truth_test.json").read_text())
        truth.update(t)
        jobs += [(s, i) for i in sorted(t)]
    with mp.get_context("fork").Pool(a.jobs) as pool:
        rows = list(pool.imap_unordered(one, jobs, chunksize=4))
    changed = [r for r in rows if r["full"] != r["alone"]]
    med = lambda i: sorted(r["seconds"][i] for r in rows if not r["go"])[len(rows) // 2]       # noqa: E731
    print(json.dumps({
        "files": len(rows), "files_with_a_difference": sum(bool(r["diff"]) for r in rows),
        "fields": collections.Counter(k for r in rows for k in r["diff"]),
        "literal_sets_missing_offline": sum(len(r["missing"]) for r in rows),
        "right": sum(r["full"] == truth[r["id"]] for r in rows),
        "pack_alone": {"right": sum(r["alone"] == truth[r["id"]] for r in rows), "answers_changed": len(changed),
                       "of_them_go": sum(r["go"] for r in changed),
                       "changed": [[truth[r["id"]], r["full"], r["alone"]] for r in changed],
                       "files_with_an_unindexed_candidate": sum(bool(r["outside"]) for r in rows)},
        "median_seconds": {"literal sets": round(med(0), 3), "pack": round(med(1), 3)}}, indent=1))
    return int(any(r["diff"] or r["missing"] for r in rows))


if __name__ == "__main__":
    raise SystemExit(main())
