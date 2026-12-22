"""One open-world measurement round, parameterised by a round file (first user: presence5).

    python evaluations/openworld_round.py ROUND.json stage1
    python evaluations/openworld_round.py ROUND.json sample  --work W --keyring K --from-status S
    python evaluations/openworld_round.py ROUND.json gobg    --work W
    python evaluations/openworld_round.py ROUND.json dev     --work W --keyring K
    python evaluations/openworld_round.py ROUND.json freeze  --work W --keyring K
    python evaluations/openworld_round.py ROUND.json run     --work W --keyring K   (test; once; checks the freeze)
    python evaluations/openworld_round.py ROUND.json score   --work W --keyring K

The round file fixes: the seed suffix, the item ranges and the prior manifests the sample must
continue, the systems (each a `core.Config` plus its literal providers), the dev grid and its
selection rule, and the paired comparisons. Snapshot, keyring, fold, seed, order, pick rule,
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

H.MIN_FREE = 3 * 1024 ** 3      # was 15 GiB (amendment 3, operator's decision); stops before the disk is full
TIMEOUT = 1800         # a guard against hangs only: no decision may depend on machine speed (amendment 2)


class Round:
    def __init__(self, path: Path):
        self.path = path.resolve()
        self.c = json.loads(self.path.read_text())
        self.dir = self.path.parent
        self.name = self.c["name"]

    # --- stage 1 ------------------------------------------------------------------------------
    def stage1_record(self) -> dict:
        return {self.path.name: H.sha256_file(self.path),
                **{f: H.sha256_file(ROOT / f) for f in self.c["code_files"]}}

    def log(self, work: Path, argv) -> None:
        work.mkdir(parents=True, exist_ok=True)
        with open(work / "commands.jsonl", "a") as f:
            f.write(json.dumps({"argv": list(argv), "stage1_record": self.stage1_record()}) + "\n")

    # --- systems ------------------------------------------------------------------------------
    def config(self, spec: dict, ratio=None) -> core.Config:
        base = core.ENGINES[spec["engine"]]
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

    def logs(self):
        return [row for u in self.up.values() for row in u.log]


class _Timeout(Exception):
    pass


def _alarm(_sig, _frm):
    raise _Timeout()


def prefetch(pv: Providers, f: core.Facts, cfg: core.Config, literals: str, got: dict) -> None:
    """Literals of every candidate into `got` (shared by all systems for one file), outside the
    timeout: downloads and cache writes are never interrupted, no system pays for another's
    downloads, and all systems see the same outcome for the same source."""
    kind = "go" if "go" in cfg.proposers and f.blob else literals
    for c in core.propose(f, pv.ctx.sources, pv.generic, cfg)[0]:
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


def decide_one(pv: Providers, f: core.Facts, cfg: core.Config, literals: str, ident: str, got: dict) -> dict:
    prefetch(pv, f, cfg, literals, got)
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(TIMEOUT)
    try:
        d = core.decide(f, cfg, pv.ctx.sources, _lookup(got, literals), pv.df, pv.generic,
                        _lookup(got, "go"), pv.gobg)
        return H3._row(ident, d)
    except _Timeout:
        return {"id": ident, "top_a": None, "top_b": None, "abstain_a": "timeout", "abstain_b": "timeout",
                "unconfirmed": [], "candidates": [], "checks": []}
    finally:
        signal.alarm(0)


def decisions(rd: Round, pv: Providers, work: Path, ids: list[str], systems: dict[str, tuple[core.Config, str]]):
    out = {k: {} for k in systems}
    for n, ident in enumerate(ids):
        data = (work / "sample" / "samples" / f"{ident}.elf").read_bytes()
        f = core.facts(data, with_exports=True, with_go=True)
        got: dict = {}
        for k, (cfg, lit) in systems.items():
            if f is None:
                out[k][ident] = {"id": ident, "top_a": None, "top_b": None, "abstain_a": "not-elf",
                                 "abstain_b": "not-elf", "unconfirmed": [], "candidates": [], "checks": []}
                continue
            ff = f if "go" in cfg.proposers else core.Facts(f.strings, f.soname, f.exports, f.path, f.imports)
            out[k][ident] = decide_one(pv, ff, cfg, lit, ident, got)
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


def frozen_ratio(w: Path):
    return json.loads((w / "dev_selected.json").read_text())["ratio"]


def cmd_run(rd: Round, ctx: H.Ctx, pv: Providers) -> None:
    w = ctx.work
    systems = systems_for(rd, frozen_ratio(w))
    ids = json.loads((w / "sample" / "manifest.json").read_text())["test"]
    out = w / rd.c["run_file"]
    done = [json.loads(l)["id"] for l in out.read_text().splitlines()] if out.exists() else []
    if done != ids[:len(done)]:
        raise SystemExit(f"{out.name} does not match the manifest order; refusing to resume")
    for i in ids[len(done):]:
        r = decisions(rd, pv, w, [i], systems)
        with open(out, "a") as f:
            f.write(json.dumps({"id": i, **{k: r[k][i] for k in systems}}) + "\n")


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
    truth = json.loads((w / "sample" / "truth_test.json").read_text())
    paths = json.loads((w / "sample" / "paths.json").read_text())
    res = [json.loads(l) for l in (w / rd.c["run_file"]).read_text().splitlines()]
    ids = json.loads((w / "sample" / "manifest.json").read_text())["test"]
    if [r["id"] for r in res] != ids:
        raise SystemExit("run rows do not cover the test manifest in order")
    seed = H.cfg()["hash"]["seed"] + "|" + rd.c["seed_suffix"]
    names = list(rd.c["systems"])
    go = {r["id"]: is_go((w / "sample" / "samples" / f"{r['id']}.elf").read_bytes()) for r in res}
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
    eco: dict[str, dict[str, int]] = {}
    for r in res:
        e = eco.setdefault(ecosystem(truth[r["id"]], paths[r["id"]], go[r["id"]]), {"n": 0, **{s: 0 for s in names}})
        e["n"] += 1
        for side in names:
            e[side] += int(r[side]["top_b"] == truth[r["id"]])
    out["per_ecosystem_right_b"] = eco
    (w / rd.c["score_file"]).write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


# --- freeze ------------------------------------------------------------------------------------

def _pip_freeze() -> str:
    return subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True).stdout


def record(rd: Round, w: Path, keyring: Path) -> dict:
    ids = json.loads((w / "sample" / "manifest.json").read_text())
    return {
        "stage1": rd.stage1_record(),
        "package_files": {f: H.sha256_file(ROOT / f) for f in rd.c["package_files"]},
        "amendments": {p.name: H.sha256_file(p) for p in sorted(rd.dir.glob("*AMENDMENT*.md"))
                       + sorted(rd.dir.glob("STAGE1_FREEZE_amended.json"))},
        "work_files": {f: H.sha256_file(w / f) for f in rd.c["work_files"]},
        "test_samples_sha256": hashlib.sha256("".join(
            H.sha256_file(w / "sample" / "samples" / f"{i}.elf") for i in ids["test"]).encode()).hexdigest(),
        "selected": json.loads((w / "dev_selected.json").read_text()),
        "n_test": len(ids["test"]),
        "inrelease_sha256": H.sha256_file(next((w / "cache").glob("InRelease.*"))),
        "keyring_sha256": H.sha256_file(keyring),
        "python_env_sha256": hashlib.sha256(_pip_freeze().encode()).hexdigest(),
    }


def check(rd: Round, w: Path, keyring: Path) -> None:
    fz = json.loads((rd.dir / rd.c["freeze_file"]).read_text())
    now = record(rd, w, keyring)
    bad = [k for k in fz if k not in ("frozen_at", "git") and fz[k] != now.get(k)]
    amended = rd.dir / "STAGE1_FREEZE_amended.json"       # the original stays as committed
    s1 = json.loads((amended if amended.exists() else rd.dir / "STAGE1_FREEZE.json").read_text())
    if s1 != now["stage1"]:
        bad.append("stage1 vs STAGE1_FREEZE.json")
    if bad:
        raise SystemExit(f"freeze check failed: {bad}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("round", type=Path)
    ap.add_argument("command", choices=["stage1", "sample", "gobg", "dev", "freeze", "check", "run", "score"])
    ap.add_argument("--work", type=Path)
    ap.add_argument("--keyring", type=Path)
    ap.add_argument("--from-status", type=Path)
    a = ap.parse_args(argv)
    rd = Round(a.round)
    if a.command == "stage1":
        print(json.dumps(rd.stage1_record(), indent=1))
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
        cmd_sample(rd, ctx, a.from_status)
    elif a.command == "dev":
        cmd_dev(rd, ctx, Providers(ctx, a.work))
    elif a.command == "run":
        cmd_run(rd, ctx, Providers(ctx, a.work))
        check(rd, a.work, a.keyring)
        print("freeze check passed after the run")
    elif a.command == "score":
        cmd_score(rd, ctx)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
