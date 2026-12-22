"""One open-world measurement round, parameterised by a round file (first user: presence5).

    python evaluations/openworld_round.py ROUND.json stage1  [--work W]
    python evaluations/openworld_round.py ROUND.json dryrun  --work W --keyring K   (spent files; must repeat the probe)
    python evaluations/openworld_round.py ROUND.json sample  --work W --keyring K --from-status S
    python evaluations/openworld_round.py ROUND.json gobg    --work W
    python evaluations/openworld_round.py ROUND.json dev     --work W --keyring K
    python evaluations/openworld_round.py ROUND.json freeze  --work W --keyring K
    python evaluations/openworld_round.py ROUND.json run     --work W --keyring K   (test; once; checks the freeze)
    python evaluations/openworld_round.py ROUND.json score   --work W --keyring K

The round file fixes: the seed suffix, the item ranges and the prior manifests the sample must
continue, the systems (each a `core.Config` plus its literal providers), the dev grid and its
selection rule, and the paired comparisons. A round without a grid has no dev set. With `truth_absent` every
system also decides each file with its true source hidden (`Hidden`, `View`); any name given then is false.
Snapshot, keyring, fold, seed, order, pick rule,
background df and generic table are presence2/3's (their harnesses, unchanged, are imported).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import signal
import subprocess
import sys
from dataclasses import replace
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "evaluations" / "presence2"), str(ROOT / "evaluations" / "presence3")]

import harness as H                                                        # noqa: E402  (presence2)
import harness3 as H3                                                      # noqa: E402  (presence3)
from binsbom.openworld import core                                         # noqa: E402
from binsbom.openworld.corroborate import Unavailable                      # noqa: E402
from binsbom.openworld.engine import UpstreamLiterals                      # noqa: E402
from binsbom.openworld.gofile import GoBackground, UpstreamLiteralsGo, is_go, search_space  # noqa: E402
from binsbom.openworld.propose3 import UpstreamLiterals3                   # noqa: E402
from binsbom.openworld.strindex import StringIndex                         # noqa: E402

H.MIN_FREE = 3 * 1024 ** 3      # was 15 GiB (amendment 3, operator's decision); stops before the disk is full
TIMEOUT = 1800         # a guard against hangs only: no decision may depend on machine speed (amendment 2)
ABSENT = "@absent"
FAILED = ("download-failed", "verify-failed")


def stem(s: str) -> str:
    return re.sub(r"[-.]?\d[\d.]*$", "", s) or s


class Hidden:
    """The package map without `truth` and every source of the same name once a trailing version is cut."""

    def __init__(self, sources, truth: str | None = None):
        self.s, self.st = sources, stem(truth) if truth else None

    def gone(self, name: str) -> bool:
        return self.st is not None and stem(name) == self.st

    def map_token(self, t: str) -> set[str]:
        return {x for x in self.s.map_token(t) if not self.gone(x)}


class View:
    """The string index under the same hiding. `share` is not told: strings only the hidden source holds stay
    unexplained, as they would be if it had never been indexed."""

    def __init__(self, index: StringIndex, hidden: Hidden):
        self.i, self.h = index, hidden

    def rank(self, strings, top):
        return self.i.rank(strings, top, self.h.gone)

    def share(self, strings, source):
        return self.i.share(strings, source)


class Round:
    def __init__(self, path: Path):
        self.path = path.resolve()
        self.c = json.loads(self.path.read_text())
        self.dir = self.path.parent
        self.name = self.c["name"]

    # --- stage 1 ------------------------------------------------------------------------------
    def stage1_record(self, work: Path | None = None) -> dict:
        early = self.c.get("stage1_work_files", [])
        if early and work is None:
            raise SystemExit("this round's stage 1 covers work files: give --work")
        return {self.path.name: H.sha256_file(self.path),
                **{f: H.sha256_file(ROOT / f) for f in self.c["code_files"]},
                **{f"work:{f}": H.sha256_file(work / f) if (work / f).exists() else None for f in early}}

    def check_stage1(self, work: Path) -> None:
        amended = self.dir / "STAGE1_FREEZE_amended.json"       # the original stays as committed
        s1 = json.loads((amended if amended.exists() else self.dir / "STAGE1_FREEZE.json").read_text())
        now = self.stage1_record(work)
        if s1 != now:
            raise SystemExit(f"stage 1 differs: {sorted(k for k in s1.keys() | now.keys() if s1.get(k) != now.get(k))}")

    def log(self, work: Path, argv) -> None:
        work.mkdir(parents=True, exist_ok=True)
        with open(work / "commands.jsonl", "a") as f:
            f.write(json.dumps({"argv": list(argv), "stage1_record": self.stage1_record(work)}) + "\n")

    # --- systems ------------------------------------------------------------------------------
    def config(self, spec: dict, ratio=None) -> core.Config:
        base = core.ENGINES[spec["engine"]]
        if spec["engine"] >= 4:                                  # complete engines; only the 0.05 rule can be changed
            return replace(base, name_share=Fraction(spec["name_share"])) if "name_share" in spec else base
        props = base.proposers + (("go",) if spec.get("go") else ())
        r = spec.get("ratio")
        if r == "selected":
            r = ratio
        r = (int(r[0]), Fraction(r[1])) if r else None
        return core.Config(base.params, base.G, base.N, props, base.tie, base.veto, bool(spec.get("exclude")), r)

    def grid(self) -> list:
        return [None if p is None else [int(p[0]), str(p[1])] for p in self.c["grid"]["ratio"]]


def ratio_key(p) -> str:
    return "off" if p is None else f"m={p[0]},r={p[1]}"


class Providers:
    def __init__(self, ctx: H.Ctx, work: Path):
        self.ctx = ctx
        self.up = {"v1": H3.SafeLiterals(UpstreamLiterals(ctx.archive, ctx.sources, cache_dir=work / "literals")),
                   "v3": H3.SafeLiterals(UpstreamLiterals3(ctx.archive, ctx.sources, cache_dir=work / "literals3")),
                   "go": H3.SafeLiterals(UpstreamLiteralsGo(ctx.archive, ctx.sources, cache_dir=work / "literals_go"))}
        self.df = H.DfTable.load(work / "background" / "df.bin")
        self.generic = H3.load_generic(work)
        bg = work / "background" / "go_background.json"
        self.gobg = GoBackground(search_space(Path(p).expanduser().read_bytes())
                                 for p in json.loads(bg.read_text())["files"]) if bg.exists() else None
        self.index = StringIndex.load(work / "index.bin") if (work / "index.bin").exists() else None

    def logs(self):
        return [row for u in self.up.values() for row in u.log]


class _Timeout(Exception):
    pass


def _alarm(_sig, _frm):
    raise _Timeout()


def prefetch(pv: Providers, f: core.Facts, cfg: core.Config, literals: str, got: dict, sources, index) -> None:
    """Literals of every candidate into `got` (shared by all systems for one file), outside the
    timeout: downloads and cache writes are never interrupted, no system pays for another's
    downloads, and all systems see the same outcome for the same source."""
    kind = "go" if "go" in cfg.proposers and f.blob else literals
    cands = core.propose(f, sources, pv.generic, cfg)[0]
    for c in cands + core.index_candidates(f, cfg, index, cands):
        if (kind, c.source) not in got:
            try:
                got[kind, c.source] = pv.up[kind](c.source)
            except Unavailable as e:
                got[kind, c.source] = e


def _lookup(got: dict, kind: str):
    def literals_for(source: str) -> set[bytes]:
        v = got[kind, source]
        if isinstance(v, Unavailable):
            raise v
        return v
    return literals_for


def decide_one(pv: Providers, f: core.Facts, cfg: core.Config, literals: str, ident: str, got: dict,
               absent: str | None = None) -> dict:
    sources = Hidden(pv.ctx.sources, absent)
    index = View(pv.index, sources) if pv.index else None
    prefetch(pv, f, cfg, literals, got, sources, index)
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(TIMEOUT)
    try:
        d = core.decide(f, cfg, sources, _lookup(got, literals), pv.df, pv.generic,
                        _lookup(got, "go"), pv.gobg, index)
        return H3._row(ident, d)
    except _Timeout:
        return {"id": ident, "top_a": None, "top_b": None, "abstain_a": "timeout", "abstain_b": "timeout",
                "unconfirmed": [], "candidates": [], "checks": []}
    finally:
        signal.alarm(0)


def decisions(rd: Round, pv: Providers, work: Path, ids: list[str], systems: dict[str, tuple[core.Config, str]],
              absent: dict | None = None, sample: Path | None = None):
    """`absent`: id -> true source; adds a "<system>@absent" decision with that source hidden."""
    sample = sample or work / "sample"
    conds = [(k, k, None) for k in systems] + ([(k + ABSENT, k, absent) for k in systems] if absent else [])
    out = {name: {} for name, _, _ in conds}
    for n, ident in enumerate(ids):
        data = (sample / "samples" / f"{ident}.elf").read_bytes()
        f = core.facts(data, with_exports=True, with_go=True)
        got: dict = {}
        for name, k, hide in conds:
            cfg, lit = systems[k]
            if f is None:
                out[name][ident] = {"id": ident, "top_a": None, "top_b": None, "abstain_a": "not-elf",
                                 "abstain_b": "not-elf", "unconfirmed": [], "candidates": [], "checks": []}
                continue
            ff = f if "go" in cfg.proposers else core.Facts(f.strings, f.soname, f.exports, f.path, f.imports)
            out[name][ident] = decide_one(pv, ff, cfg, lit, ident, got, hide[ident] if hide else None)
        H.disk_guard()
        print(f"[{n + 1}/{len(ids)}] {ident[:12]}", flush=True)
    with open(work / "literals_log.jsonl", "a") as fh:
        for row in pv.logs():
            fh.write(json.dumps(row) + "\n")
    return out


# --- sample ----------------------------------------------------------------------------------

def cmd_sample(rd: Round, ctx: H.Ctx, from_status: Path | None) -> None:
    c = rd.c["sample"]
    seed = H.cfg()["hash"]["seed"]
    out = ctx.work / "sample"
    (out / "samples").mkdir(parents=True, exist_ok=True)
    status_path = out / "status.jsonl"
    if not status_path.exists():
        if from_status is None or H.sha256_file(from_status) != c["prior_status_sha256"]:
            raise SystemExit("copy the previous round's sample/status.jsonl (sha256 in the round file) with --from-status")
        shutil.copyfile(from_status, status_path)
    seen = {json.loads(l)["source"]: json.loads(l) for l in status_path.read_text().splitlines()}
    pk = ctx.packages
    by_source: dict[str, list] = {}
    for b in pk.values():
        if not H.excluded(b.package):
            by_source.setdefault(b.source, []).append(b)
    want, order = c["eligible_count"], H.population(pk, seed)
    for src in order:
        if sum(1 for r in seen.values() if r["eligible"]) >= want:
            break
        if src in seen:
            continue
        H.disk_guard()
        per_binary, statuses = {}, {}
        for b in sorted(by_source[src], key=lambda x: x.package):
            st, elves = ctx.eligible_elves(b)
            statuses[b.package] = st
            if elves:
                per_binary[b.package] = elves
        chosen = H.pick(seed, per_binary)
        rec = {"source": src, "eligible": chosen is not None, "binaries": statuses}
        if chosen:
            pkg, path, data = chosen
            ident = hashlib.sha256(data).hexdigest()
            (out / "samples" / f"{ident}.elf").write_bytes(data)
            rec.update(package=pkg, path=path, id=ident, version=pk[pkg].version, truth=pk[pkg].source)
        seen[src] = rec
        with open(status_path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        print(f"{src}: {'eligible' if chosen else 'not eligible'} "
              f"({sum(1 for r in seen.values() if r['eligible'])}/{want})", flush=True)
    rank = {s: i for i, s in enumerate(order)}
    items = sorted((r for r in seen.values() if r["eligible"]), key=lambda r: rank[r["source"]])[:want]
    if len(items) < want:
        raise SystemExit(f"only {len(items)} eligible items")
    prior = []
    for m in c["prior_manifests"]:
        mm = json.loads(Path(m).expanduser().read_text())
        prior += mm["dev"] + mm["test"]
    if [r["id"] for r in items[:c["skip"]]] != prior:
        raise SystemExit(f"items 1-{c['skip']} differ from the prior manifests")
    a, b = c["skip"], c["skip"] + c["dev"]
    dev, test = items[a:b], items[b:want]
    assert not {r["source"] for r in items[:a]} & {r["source"] for r in dev + test}
    (out / "manifest.json").write_text(json.dumps({"dev": [r["id"] for r in dev], "test": [r["id"] for r in test]}, indent=1))
    (out / "truth_dev.json").write_text(json.dumps({r["id"]: r["truth"] for r in dev}, indent=1))
    (out / "truth_test.json").write_text(json.dumps({r["id"]: r["truth"] for r in test}, indent=1))
    (out / "paths.json").write_text(json.dumps({r["id"]: r["path"] for r in dev + test}, indent=1))
    summary = {k: H.sha256_file(out / k) for k in
               ("manifest.json", "truth_dev.json", "truth_test.json", "paths.json", "status.jsonl")}
    summary["examined"] = len(seen)
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary))


def cmd_gobg(rd: Round, work: Path) -> None:
    """Go background = Go ELF files of the spent rounds, one per source package (round file order)."""
    files, seen = [], set()
    for w in rd.c["go_background"]["work_dirs"]:
        w = Path(w).expanduser()
        truth = {}
        for t in ("truth_dev.json", "truth_test.json"):
            truth.update(json.loads((w / "sample" / t).read_text()))
        for ident in sorted(truth):
            p = w / "sample" / "samples" / f"{ident}.elf"
            if truth[ident] in seen or not is_go(p.read_bytes()):
                continue
            seen.add(truth[ident])
            files.append(str(p))
    rec = {"files": files, "sources": sorted(seen), "sha256": [H.sha256_file(Path(p)) for p in files]}
    (work / "background").mkdir(parents=True, exist_ok=True)
    (work / "background" / "go_background.json").write_text(json.dumps(rec, indent=1))
    print(json.dumps({"n": len(files)}))


# --- dev / run / score -------------------------------------------------------------------------

def systems_for(rd: Round, ratio) -> dict[str, tuple[core.Config, str]]:
    return {k: (rd.config(s, ratio), s["literals"]) for k, s in rd.c["systems"].items()}


def _metrics(rows: dict, ids: list[str], truth: dict) -> dict:
    return H.metrics([(int(rows[i]["top_a"] == truth[i]), int(rows[i]["top_b"] == truth[i]),
                       int(rows[i]["top_a"] is not None), int(rows[i]["top_b"] is not None)) for i in ids])


def select(rd: Round, rows_by_point: dict, ids: list[str], truth: dict):
    g = rd.c["grid"]
    floor = Fraction(g["precision_floor"])
    best, best_key = None, None
    for p in rd.grid():
        rows = rows_by_point[ratio_key(p)]
        right = sum(1 for i in ids if rows[i]["top_b"] == truth[i])
        named = sum(1 for i in ids if rows[i]["top_b"] is not None)
        if p is not None and (named == 0 or Fraction(right, named) < floor):
            continue
        key = (right, p is None, p[0] if p else 0, Fraction(p[1]) if p else 0)
        if best_key is None or key > best_key:
            best, best_key = p, key
    return best


def cmd_dev(rd: Round, ctx: H.Ctx, pv: Providers) -> None:
    w = ctx.work
    ids = json.loads((w / "sample" / "manifest.json").read_text())["dev"]
    truth = json.loads((w / "sample" / "truth_dev.json").read_text())
    tuned = rd.c["grid"]["system"]
    spec = rd.c["systems"][tuned]
    points = {ratio_key(p): (rd.config(spec, p), spec["literals"]) for p in rd.grid()}
    rows = decisions(rd, pv, w, ids, points)
    best = select(rd, rows, ids, truth)
    others = {k: v for k, v in systems_for(rd, best).items() if k != tuned}
    rows.update(decisions(rd, pv, w, ids, others))
    (w / "dev_rows.json").write_text(json.dumps(rows))
    summary = {k: _metrics(r, ids, truth) for k, r in rows.items()}
    sel = {"ratio": best, "system": tuned, "n": len(ids)}
    (w / "dev_grid.json").write_text(json.dumps(summary, indent=1))
    (w / "dev_selected.json").write_text(json.dumps(sel, indent=1))
    print(json.dumps({"selected": sel, "summary": summary}, indent=1))


def frozen_ratio(rd: Round, w: Path):
    if "grid" not in rd.c:
        return None
    return json.loads((w / "dev_selected.json").read_text())["ratio"]


def hiding(rd: Round, sample: Path) -> dict | None:
    return json.loads((sample / "truth_test.json").read_text()) if rd.c.get("truth_absent") else None


def failed(row: dict) -> bool:
    """No name, and the harness rather than the engine may be the reason: a timeout, or a candidate's download."""
    return row["top_b"] is None and (row["abstain_b"] == "timeout" or any(c[1] in FAILED for c in row["checks"]))


def to_retry(rows: list) -> list[str]:
    return [r["id"] for r in rows
            if any(c[1] == "download-failed" for k, v in r.items() if k != "id" for c in v["checks"])]


def with_retries(res: list, again: Path) -> list:
    """The later row of every file that met a failed download; refuses to go on when one was not run again."""
    better = {r["id"]: r for r in map(json.loads, again.read_text().splitlines())} if again.exists() else {}
    if set(to_retry(res)) - better.keys():
        raise SystemExit("files with failed downloads were not run again: repeat `run`, which resumes")
    return [better.get(r["id"], r) for r in res]


def cmd_run(rd: Round, ctx: H.Ctx, pv: Providers) -> None:
    w = ctx.work
    systems = systems_for(rd, frozen_ratio(rd, w))
    hide = hiding(rd, w / "sample")
    ids = json.loads((w / "sample" / "manifest.json").read_text())["test"]
    out = w / rd.c["run_file"]
    done = [json.loads(l)["id"] for l in out.read_text().splitlines()] if out.exists() else []
    if done != ids[:len(done)]:
        raise SystemExit(f"{out.name} does not match the manifest order; refusing to resume")
    for i in ids[len(done):]:
        r = decisions(rd, pv, w, [i], systems, hide)
        with open(out, "a") as f:
            f.write(json.dumps({"id": i, **{k: r[k][i] for k in r}}) + "\n")
    if not rd.c.get("retry_file"):
        return
    # One more try for files that met a failed download; the first rows stay in the run file.
    again = w / rd.c["retry_file"]
    tried = {json.loads(l)["id"] for l in again.read_text().splitlines()} if again.exists() else set()
    rows = [json.loads(l) for l in out.read_text().splitlines()]
    todo = [i for i in to_retry(rows) if i not in tried]
    print(f"{len(todo)} files to retry", flush=True)
    fresh = Providers(ctx, w)                                    # forgets the failures kept in memory
    again.touch()
    for i in todo:
        r = decisions(rd, fresh, w, [i], systems, hide)
        with open(again, "a") as f:
            f.write(json.dumps({"id": i, **{k: r[k][i] for k in r}}) + "\n")


def ecosystem(truth: str, path: str, go: bool) -> str:
    if go:
        return "Go"
    if truth.startswith(("r-cran-", "r-bioc-", "r-other-")) or "/R/site-library/" in path:
        return "R"
    if truth.startswith("haskell-") or "/haskell-packages/" in path:
        return "Haskell"
    if re.match(r"^lib.+-perl$", truth) or "/perl5/" in path:
        return "Perl"
    if truth.startswith(("python-", "python3-")) or ".cpython-" in path or "/dist-packages/" in path:
        return "Python"
    if truth.startswith("ruby-") or "/ruby/" in path or "/rubygems-integration/" in path:
        return "Ruby"
    if truth.startswith("rust-"):
        return "Rust"
    return "other"


def cmd_score(rd: Round, ctx: H.Ctx) -> None:
    w = ctx.work
    res = [json.loads(l) for l in (w / rd.c["run_file"]).read_text().splitlines()]
    if rd.c.get("retry_file"):
        res = with_retries(res, w / rd.c["retry_file"])
    out = score_rows(rd, res, w / "sample")
    (w / rd.c["score_file"]).write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


def absent_score(rd: Round, res: list, truth: dict, seed: str) -> dict:
    out = {}
    for side in rd.c["systems"]:
        k = side + ABSENT
        names = [[r[k]["top_b"], truth[r["id"]]] for r in res if r[k]["top_b"] is not None]
        fails = [r["id"] for r in res if failed(r[k])]                                  # counted as named
        rows = [(0, 0, 0, int(r[k]["top_b"] is not None or failed(r[k]))) for r in res]
        out[side] = {"named": len(names) + len(fails), "n": len(res), "failures_counted": fails,
                     "coverage_b": H.metrics(rows)["coverage_b"], "bootstrap": H.bootstrap(rows, seed)["ci95"]["coverage_b"],
                     "names": names}
    return out


def compare_rows(res: list, truth: dict, base: str, new: str) -> dict:
    ok = lambda r, s: r[s]["top_b"] == truth[r["id"]]                                   # noqa: E731
    show = lambda r: [truth[r["id"]], r[base]["top_b"], r[new]["top_b"]]                # noqa: E731
    return {"gained": [show(r) for r in res if ok(r, new) and not ok(r, base)],
            "lost": [show(r) for r in res if ok(r, base) and not ok(r, new)]}


def decision(rd: Round, out: dict) -> dict:
    d = rd.c["decision"]
    gain, named = out[d["primary"]], out["truth_absent"][d["system"]]
    lo = gain["ci95"][0]
    a, b = lo > 0, Fraction(named["named"], named["n"]) <= Fraction(d["max_absent"])
    return {"primary_ci_above_0": a, "absent_within_limit": b, "new_default": a and b}


def score_rows(rd: Round, res: list, sample: Path) -> dict:
    truth = json.loads((sample / "truth_test.json").read_text())
    paths = json.loads((sample / "paths.json").read_text())
    ids = json.loads((sample / "manifest.json").read_text())["test"]
    if [r["id"] for r in res] != ids:
        raise SystemExit("run rows do not cover the test manifest in order")
    seed = H.cfg()["hash"]["seed"] + "|" + rd.c["seed_suffix"]
    names = list(rd.c["systems"])
    go = {r["id"]: is_go((sample / "samples" / f"{r['id']}.elf").read_bytes()) for r in res}
    hosts_table = set(rd.c["host_sources"])
    out = {}
    for side in names:
        rows = [(int(r[side]["top_a"] == truth[r["id"]]), int(r[side]["top_b"] == truth[r["id"]]),
                 int(r[side]["top_a"] is not None), int(r[side]["top_b"] is not None)) for r in res]
        abst: dict[str, int] = {}
        for r in res:
            k = r[side]["abstain_b"]
            if k:
                abst[k] = abst.get(k, 0) + 1
        wrong = [[r[side]["top_b"], truth[r["id"]]] for r in res if r[side]["top_b"] and r[side]["top_b"] != truth[r["id"]]]
        out[side] = {"point": H.metrics(rows), "bootstrap": H.bootstrap(rows, seed), "abstain_b": abst, "wrong": wrong,
                     "wrong_host_table": sum(1 for t, _ in wrong if t in hosts_table),
                     "go_files": {"n": sum(go.values()),
                                  "right": sum(1 for r in res if go[r["id"]] and r[side]["top_b"] == truth[r["id"]]),
                                  "wrong": sum(1 for r in res if go[r["id"]] and r[side]["top_b"]
                                               and r[side]["top_b"] != truth[r["id"]])}}
    pair = lambda a, b: [(int(r[a]["top_b"] == truth[r["id"]]), int(r[b]["top_b"] == truth[r["id"]])) for r in res]
    for cmp in rd.c["comparisons"]:
        out[cmp["name"]] = H3.score_paired(pair(cmp["base"], cmp["new"]), seed)
        if rd.c.get("truth_absent"):
            out[cmp["name"]].update(compare_rows(res, truth, cmp["base"], cmp["new"]))
    eco: dict[str, dict[str, int]] = {}
    for r in res:
        e = eco.setdefault(ecosystem(truth[r["id"]], paths[r["id"]], go[r["id"]]), {"n": 0, **{s: 0 for s in names}})
        e["n"] += 1
        for side in names:
            e[side] += int(r[side]["top_b"] == truth[r["id"]])
    out["per_ecosystem_right_b"] = eco
    if rd.c.get("truth_absent"):
        for side in names:
            by: dict[str, int] = {}
            for r in res:
                if r[side]["top_b"] == truth[r["id"]]:
                    rule = next(c[1] for c in r[side]["candidates"] if c[0] == r[side]["top_b"])
                    by[rule] = by.get(rule, 0) + 1
            out[side]["right_by_proposer"] = by
            out[side]["failures"] = [r["id"] for r in res if failed(r[side])]
        out["truth_absent"] = absent_score(rd, res, truth, seed)
        out["decision"] = decision(rd, out)
    return out


def cmd_dryrun(rd: Round, ctx: H.Ctx, pv: Providers, part: str) -> None:
    """Every system on a spent sample, file by file against the answers recorded there. Resumes."""
    c, w = rd.c["dry_run"], ctx.work
    sample = Path(c["sample"]).expanduser()
    i, n = map(int, part.split("/"))
    ids = json.loads((sample / "manifest.json").read_text())["test"]
    systems, hide = systems_for(rd, frozen_ratio(rd, w)), hiding(rd, sample)
    out = w / f"dryrun_{i}of{n}.jsonl"
    done = {json.loads(l)["id"] for l in out.read_text().splitlines()} if out.exists() else set()
    for ident in ids[i::n]:
        if ident not in done:
            r = decisions(rd, pv, w, [ident], systems, hide, sample)
            with open(out, "a") as f:
                f.write(json.dumps({"id": ident, **{k: r[k][ident] for k in r}}) + "\n")


def cmd_drycheck(rd: Round, ctx: H.Ctx) -> None:
    c, w = rd.c["dry_run"], ctx.work
    sample = Path(c["sample"]).expanduser()
    rows = {r["id"]: r for p in sorted(w.glob("dryrun_*of*.jsonl")) for r in map(json.loads, p.read_text().splitlines())}
    res = [rows[i] for i in json.loads((sample / "manifest.json").read_text())["test"]]
    want = {r["id"]: r for r in json.loads((w / c["expect"]).read_text()) if r["round"] == c["expect_round"]}
    diff = [(r["id"], cond, side, r[side + suffix]["top_b"], want[r["id"]][cond][key])
            for r in res for cond, suffix in (("present", ""), ("absent", ABSENT))
            for side, key in c["columns"].items() if r[side + suffix]["top_b"] != want[r["id"]][cond][key]]
    out = score_rows(rd, res, sample)
    summary = {"files": len(res), "differences": diff,
               "right": {s: sum(r[s]["top_b"] == want[r["id"]]["truth"] for r in res) for s in rd.c["systems"]},
               "absent_named": {s: out["truth_absent"][s]["named"] for s in rd.c["systems"]},
               "decision_code_on_spent_data": out["decision"]}
    (w / "dryrun_score.json").write_text(json.dumps(out, indent=1))
    (w / "dryrun_summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    if diff:
        raise SystemExit("dry run differs from the recorded answers")


# --- freeze ------------------------------------------------------------------------------------

def _pip_freeze() -> str:
    return subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True).stdout


def record(rd: Round, w: Path, keyring: Path) -> dict:
    ids = json.loads((w / "sample" / "manifest.json").read_text())
    return {
        "stage1": rd.stage1_record(w),
        "package_files": {f: H.sha256_file(ROOT / f) for f in rd.c["package_files"]},
        "amendments": {p.name: H.sha256_file(p) for p in sorted(rd.dir.glob("*AMENDMENT*.md"))
                       + sorted(rd.dir.glob("STAGE1_FREEZE_amended.json"))},
        "work_files": {f: H.sha256_file(w / f) for f in rd.c["work_files"]},
        "test_samples_sha256": hashlib.sha256("".join(
            H.sha256_file(w / "sample" / "samples" / f"{i}.elf") for i in ids["test"]).encode()).hexdigest(),
        "selected": json.loads((w / "dev_selected.json").read_text()) if "grid" in rd.c else None,
        "n_test": len(ids["test"]),
        "inrelease_sha256": H.sha256_file(next((w / "cache").glob("InRelease.*"))),
        "keyring_sha256": H.sha256_file(keyring),
        "python_env_sha256": hashlib.sha256(_pip_freeze().encode()).hexdigest(),
    }


def check(rd: Round, w: Path, keyring: Path) -> None:
    fz = json.loads((rd.dir / rd.c["freeze_file"]).read_text())
    now = record(rd, w, keyring)
    bad = [k for k in fz if k not in ("frozen_at", "git") and fz[k] != now.get(k)]
    if bad:
        raise SystemExit(f"freeze check failed: {bad}")
    rd.check_stage1(w)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("round", type=Path)
    ap.add_argument("command", choices=["stage1", "sample", "gobg", "dev", "dryrun", "drycheck", "freeze",
                                        "check", "run", "score"])
    ap.add_argument("--work", type=Path)
    ap.add_argument("--keyring", type=Path)
    ap.add_argument("--from-status", type=Path)
    ap.add_argument("--part", default="0/1", help="dryrun: files I, I+N, I+2N, ... as I/N")
    a = ap.parse_args(argv)
    rd = Round(a.round)
    if a.command == "stage1":
        rec = rd.stage1_record(a.work)
        if None in rec.values():
            raise SystemExit(f"missing: {[k for k, v in rec.items() if v is None]}")
        print(json.dumps(rec, indent=1))
        return 0
    rd.log(a.work, sys.argv)
    if a.command == "gobg":
        cmd_gobg(rd, a.work)
        return 0
    if a.command == "freeze":
        rec = record(rd, a.work, a.keyring)
        rec["git"] = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                                    text=True).stdout.strip()
        (rd.dir / rd.c["freeze_file"]).write_text(json.dumps(rec, indent=1) + "\n")
        print(f"wrote {rd.c['freeze_file']}")
        return 0
    ctx = H.Ctx(a.work, a.keyring)
    if a.command in ("check", "run", "score"):
        check(rd, a.work, a.keyring)
        print("freeze check passed", flush=True)
    if a.command == "sample":
        rd.check_stage1(a.work)
        cmd_sample(rd, ctx, a.from_status)
    elif a.command == "dev":
        cmd_dev(rd, ctx, Providers(ctx, a.work))
    elif a.command == "run":
        cmd_run(rd, ctx, Providers(ctx, a.work))
        check(rd, a.work, a.keyring)
        print("freeze check passed after the run")
    elif a.command == "dryrun":
        cmd_dryrun(rd, ctx, Providers(ctx, a.work), a.part)
    elif a.command == "drycheck":
        cmd_drycheck(rd, ctx)
    elif a.command == "score":
        cmd_score(rd, ctx)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
