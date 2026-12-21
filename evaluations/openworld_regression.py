"""Regression oracle for the open-world engine: re-decide every recorded row of the frozen runs with
`binsbom.openworld.core` and require the same serialized decision.

    python evaluations/openworld_regression.py [--p3 ~/work/presence3_work] [--p4 ~/work/presence4_work]

Offline by default: only the work dirs' caches are read (a missing entry shows as download-failed).
A literal set whose load failed with a decompression error (presence3 Amendment 1, SafeLiterals) was
never written to the disk cache, so those few sources need `--fetch` (Debian hosts only, as the runs).
Rows compared with presence3's `_row` (top_a, top_b, abstain reasons, unconfirmed, candidates with rule
and token, checks with status, matches and weight):
  presence3 test2 run_test2.jsonl   v2 (G=10, N=10, weight) and v2_path (+ path tier)
  presence4 test3 run_test3.jsonl   v2, v3 (tie=weight, veto=off), v3sn (v3 proposals, v1 literals)
  presence4 dev3  dev_rows.json     v2 and all six v3 grid points
Exit 1 on any difference.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "evaluations" / "presence2"), str(ROOT / "evaluations" / "presence3")]

import harness as H                                                     # noqa: E402
import harness3 as H3                                                   # noqa: E402
from binsbom.openworld import core                                      # noqa: E402
from binsbom.openworld.engine import UpstreamLiterals                   # noqa: E402
from binsbom.openworld.fetch import Archive                             # noqa: E402
from binsbom.openworld.propose3 import UpstreamLiterals3                # noqa: E402
from devsecops.openworld_presence import _Offline                       # noqa: E402

V2 = core.ENGINES[2]
V3 = core.ENGINES[3]


def _ctx(work: Path, fetch: bool) -> H.Ctx:
    ctx = H.Ctx(work, work / "debian-archive-keyring.gpg")
    if fetch:
        return ctx
    c = H.cfg()["snapshot"]
    ctx.archive = Archive(c["timestamp"], c["suite"], work / "debian-archive-keyring.gpg", work / "cache",
                          opener=_Offline(), retries=0)
    return ctx


class _Run:
    def __init__(self, work: Path, fetch: bool, via: bool = False):
        self.work, self.ctx, self.via = work, _ctx(work, fetch), via
        self.df = H.DfTable.load(work / "background" / "df.bin")
        self.generic = H3.load_generic(work)
        self.paths = json.loads((work / "sample" / "paths.json").read_text())
        self.up1 = H3.SafeLiterals(UpstreamLiterals(self.ctx.archive, self.ctx.sources, cache_dir=work / "literals"))
        self.up3 = H3.SafeLiterals(UpstreamLiterals3(self.ctx.archive, self.ctx.sources, cache_dir=work / "literals3"))

    def row(self, ident: str, cfg: core.Config, up, path: bool = False) -> dict | None:
        data = (self.work / "sample" / "samples" / f"{ident}.elf").read_bytes()
        f = core.facts(data, self.paths[ident] if path else None, with_exports="loader" in cfg.proposers)
        if f is None:
            return None
        if self.via:                     # through the names the frozen harnesses call
            from binsbom.openworld.propose2 import Settings, decide2
            from binsbom.openworld.propose3 import Settings3, decide3
            base = Settings(cfg.params, cfg.G, cfg.N, cfg.tie, "path" in cfg.proposers)
            if "loader" in cfg.proposers:
                d = decide3(f.strings, f.soname, list(f.exports), self.ctx.sources, up, self.df, self.generic,
                            Settings3(base, cfg.tie, cfg.veto), f.path)
            else:
                d = decide2(f.strings, f.soname, self.ctx.sources, up, self.df, self.generic, base, f.path)
            return H3._row(ident, d)
        return H3._row(ident, core.decide(f, cfg, self.ctx.sources, up, self.df, self.generic))


def compare(label: str, want: dict, got: dict | None, diffs: list) -> None:
    if got is None:                       # not an ELF file: the frozen harnesses wrote a fixed empty row
        if want.get("abstain_b") != "not-elf":
            diffs.append((label, want["id"], "not-elf here, not in the recorded row"))
        return
    for k in ("top_a", "top_b", "abstain_a", "abstain_b", "unconfirmed", "candidates", "checks"):
        if want.get(k) != got.get(k):
            diffs.append((label, want["id"], k, want.get(k), got.get(k)))
            return


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--p3", type=Path, default=Path.home() / "work" / "presence3_work")
    ap.add_argument("--p4", type=Path, default=Path.home() / "work" / "presence4_work")
    ap.add_argument("--fetch", action="store_true", help="allow downloads for uncached failed loads")
    ap.add_argument("--via-wrappers", action="store_true", help="decide through propose2/propose3's functions")
    a = ap.parse_args(argv)
    diffs: list = []
    n = 0
    r3 = _Run(a.p3, a.fetch, a.via_wrappers)
    v2path = core.Config(V2.params, V2.G, V2.N, V2.proposers + ("path",), V2.tie)
    for line in (a.p3 / "run_test2.jsonl").read_text().splitlines():
        rec = json.loads(line)
        compare("p3 test2 v2", rec["v2"], r3.row(rec["id"], V2, r3.up1), diffs)
        compare("p3 test2 v2_path", rec["v2_path"], r3.row(rec["id"], v2path, r3.up1, path=True), diffs)
        n += 2
    r4 = _Run(a.p4, a.fetch, a.via_wrappers)
    for line in (a.p4 / "run_test3.jsonl").read_text().splitlines():
        rec = json.loads(line)
        compare("p4 test3 v2", rec["v2"], r4.row(rec["id"], V2, r4.up1), diffs)
        compare("p4 test3 v3", rec["v3"], r4.row(rec["id"], V3, r4.up3), diffs)
        compare("p4 test3 v3sn", rec["v3sn"], r4.row(rec["id"], V3, r4.up1), diffs)
        n += 3
    dev = json.loads((a.p4 / "dev_rows.json").read_text())
    for key, rows in dev.items():
        if key == "v2":
            cfg, up = V2, r4.up1
        elif key == "v3sn":
            cfg, up = V3, r4.up1
        else:                                             # "v3:tie=…,veto=…"
            kv = dict(x.split("=") for x in key.split(":", 1)[1].split(","))
            cfg, up = core.Config(V3.params, V3.G, V3.N, V3.proposers, kv["tie"], kv["veto"] == "True"), r4.up3
        for ident, want in rows.items():
            compare(f"p4 dev3 {key}", want, r4.row(ident, cfg, up), diffs)
            n += 1
    print(json.dumps({"rows_compared": n, "differences": len(diffs)}))
    for d in diffs[:20]:
        print(d)
    return 1 if diffs else 0


if __name__ == "__main__":
    raise SystemExit(main())
