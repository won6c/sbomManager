"""Build the open-world pack (binsbom.openworld.pack) from an index work directory.

  build_openworld_pack.py WORK OUT [--jobs J]

WORK is what evaluations/presence6/build_index.py filled (keys/, literals3/, build.jsonl, background/, cache/).
The output depends only on those files.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import sys
from array import array
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / "evaluations"), str(REPO / "src")]

from binsbom.openworld.core import ENGINES                                 # noqa: E402
from binsbom.openworld.corroborate import df_key                           # noqa: E402
from binsbom.openworld.engine import UpstreamLiterals                      # noqa: E402
from binsbom.openworld.pack import count_without, tokens_of, write         # noqa: E402
from binsbom.openworld.strindex import StringIndex                         # noqa: E402

G = {}


def counts(source: str):
    lits = G["read"]._cached(source)
    lits = [s for s in lits if G["df"].get(df_key(s), 0) <= G["D"]]
    return source, count_without(lits, source, G["tokens"][source])


def main() -> int:
    import openworld_round as R
    ap = argparse.ArgumentParser()
    ap.add_argument("work", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--jobs", type=int, default=7)
    a = ap.parse_args()
    w, c = a.work, R.H.cfg()["snapshot"]
    sources = R.H.Ctx(w, w / "debian-archive-keyring.gpg").sources
    df = R.H.DfTable.load(w / "background" / "df.bin")
    status = {s: "no-orig" for s in sources.names() if sources.orig(s) is None}
    for row in map(json.loads, (w / "build.jsonl").read_text().splitlines()):
        if "failed" in row:
            status[row["source"]] = row["failed"]

    def reader(p):
        def read():
            k = array("Q")
            k.frombytes(p.read_bytes())
            return k
        return read
    ix = StringIndex.build({p.name[:-4]: reader(p) for p in (w / "keys").glob("*.u64")}, max_sources=1 << 16)

    mine: dict[str, set[str]] = {s: set() for s in ix.sources}
    for name, srcs in sources.by_name.items():
        for s in srcs & mine.keys():
            mine[s].add(name)
    G.update(read=UpstreamLiterals(None, None, cache_dir=w / "literals3"), df=df, D=ENGINES[5].params.D,
             tokens={s: tokens_of(n) for s, n in mine.items()})
    with mp.get_context("fork").Pool(a.jobs) as pool:
        got = dict(pool.imap_unordered(counts, ix.sources, chunksize=20))
    names = sources.names()
    number = {s: i for i, s in enumerate(names)}
    head = {"meta": {"snapshot": c["timestamp"], "suite": c["suite"], "built_for": "engine 5"}, "D": G["D"],
            "sources": names, "indexed": ix.sources, "status": status, "generic": R.H3.load_generic(w),
            "names": {n: sorted(number[s] for s in v) for n, v in sources.by_name.items()},
            "counts": {s: n for s, (n, _) in got.items()}, "exceptions": {s: e for s, (_, e) in got.items() if e}}
    write(a.out, head, ix.keys, ix.ids, df._k, df._c)
    print(f"{len(ix.sources)} sources, {len(ix.keys)} entries, {a.out.stat().st_size / 1e6:.0f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
