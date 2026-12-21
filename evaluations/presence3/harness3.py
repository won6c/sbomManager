"""presence3: open-world v2 vs v1 on fresh files (plan_presence_v3 rev2).

    python evaluations/presence3/harness3.py stage1
    python evaluations/presence3/harness3.py generic --work W --keyring K
    python evaluations/presence3/harness3.py sample  --work W --keyring K --from-status P2/sample/status.jsonl
    python evaluations/presence3/harness3.py dev     --work W --keyring K
    python evaluations/presence3/harness3.py run     --work W --keyring K --freeze F      (test2; separate approval)
    python evaluations/presence3/harness3.py score   --work W --keyring K

Same snapshot, keyring, fold, seed, ordering, pick rule, background df and v1 code as presence2
(imported from evaluations/presence2/harness.py, unchanged). New: the generic-word table, the
continuation sample (eligible items 501-1000), the v2 engine, the paired v1/v2 runner and scorer.
"""
from __future__ import annotations

import argparse
import hashlib
import lzma
import tarfile
import zlib
import json
import random
import re
import shutil
import sys
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "evaluations" / "presence2")]

import harness as H                                                        # noqa: E402  (presence2, unchanged)
from binsbom.openworld import elfread                                     # noqa: E402
from binsbom.openworld.corroborate import Params, Unavailable, decide     # noqa: E402
from binsbom.openworld.engine import UpstreamLiterals                     # noqa: E402
from binsbom.openworld.propose2 import Settings, decide2, vocabulary      # noqa: E402
from binsbom.openworld.selfname import soname                             # noqa: E402
from binsbom.openworld.strings import strings_of                          # noqa: E402

CFG_PATH = HERE / "stage1.json"


def cfg() -> dict:
    return json.loads(CFG_PATH.read_text())


def stage1_record() -> dict:
    return {"stage1.json": H.sha256_file(CFG_PATH),
            **{f: H.sha256_file(ROOT / f) for f in cfg()["code_files"]}}


def log(work: Path, argv) -> None:
    work.mkdir(parents=True, exist_ok=True)
    with open(work / "commands.jsonl", "a") as f:
        f.write(json.dumps({"argv": list(argv), "stage1_sha256": H.sha256_file(CFG_PATH),
                            "stage1_record": stage1_record()}) + "\n")


# --- generic-word table (background fold only) ---------------------------------------

def cmd_generic(ctx: H.Ctx) -> None:
    out = ctx.work / "background"
    words_dir = out / "words"
    words_dir.mkdir(parents=True, exist_ok=True)
    rows = [l.split("\t") for l in (out / "packages.tsv").read_text().splitlines()]
    status_path = out / "generic_status.jsonl"
    done = {json.loads(l)["package"] for l in status_path.read_text().splitlines()} if status_path.exists() else set()
    pk = ctx.packages
    for n, (package, source, version, sha) in enumerate(rows):
        if package in done:
            continue
        H.disk_guard()
        b = pk[package]
        if (b.source, b.version, b.sha256) != (source, version, sha):
            raise SystemExit(f"{package}: index differs from packages.tsv")
        st, elves = ctx.eligible_elves(b)
        vocab: set[str] = set()
        for _p, data in elves:
            try:
                vocab |= vocabulary(strings_of(data, elfread.parse(data)), ctx.sources)
            except elfread.ElfError:
                pass
        (words_dir / f"{package}.txt").write_text("".join(w + "\n" for w in sorted(vocab)))
        with open(status_path, "a") as f:
            f.write(json.dumps({"package": package, "source": source, "status": st,
                                "elves": len(elves), "words": len(vocab)}) + "\n")
        print(f"[{n + 1}/{len(rows)}] {package} {st} words={len(vocab)}", flush=True)
    per_source: dict[str, set[str]] = {}
    for package, source, _v, _s in rows:
        per_source.setdefault(source, set()).update((words_dir / f"{package}.txt").read_text().split())
    counts: dict[str, int] = {}
    for ws in per_source.values():
        for w in ws:
            counts[w] = counts.get(w, 0) + 1
    (out / "generic_words.tsv").write_text("".join(f"{w}\t{c}\n" for w, c in sorted(counts.items())))
    summary = {"packages": len(rows), "sources": len(per_source), "words": len(counts),
               "generic_words_sha256": H.sha256_file(out / "generic_words.tsv")}
    (out / "generic_summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary))


def load_generic(work: Path) -> dict[str, int]:
    out = {}
    for line in (work / "background" / "generic_words.tsv").read_text().splitlines():
        w, c = line.split("\t")
        out[w] = int(c)
    return out


# --- continuation sample -------------------------------------------------------------

def cmd_sample(ctx: H.Ctx, from_status: Path | None) -> None:
    c = cfg()["sample"]
    seed = H.cfg()["hash"]["seed"]
    out = ctx.work / "sample"
    (out / "samples").mkdir(parents=True, exist_ok=True)
    status_path = out / "status.jsonl"
    if not status_path.exists():
        if from_status is None or H.sha256_file(from_status) != c["presence2_status_sha256"]:
            raise SystemExit("copy presence2's sample/status.jsonl (sha256 in stage1.json) with --from-status")
        shutil.copyfile(from_status, status_path)
    seen: dict[str, dict] = {}
    for line in status_path.read_text().splitlines():
        r = json.loads(line)
        seen[r["source"]] = r
    pk = ctx.packages
    by_source: dict[str, list] = {}
    for b in pk.values():
        if not H.excluded(b.package):
            by_source.setdefault(b.source, []).append(b)
    want = c["eligible_count"]
    order = H.population(pk, seed)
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
        n = sum(1 for r in seen.values() if r["eligible"])
        print(f"{src}: {'eligible' if chosen else 'not eligible'} ({n}/{want})", flush=True)
    rank = {s: i for i, s in enumerate(order)}
    items = sorted((r for r in seen.values() if r["eligible"]), key=lambda r: rank[r["source"]])[:want]
    if len(items) < want:
        raise SystemExit(f"only {len(items)} eligible items")
    p2 = json.loads(Path(c["presence2_manifest"]).expanduser().read_text())
    if [r["id"] for r in items[:c["skip"]]] != p2["dev"] + p2["test"]:
        raise SystemExit("items 1-500 differ from presence2's manifest")
    a, b = c["skip"], c["skip"] + c["dev"]
    dev, test = items[a:b], items[b:want]
    used = {r["source"] for r in items[:a]}
    assert not used & {r["source"] for r in dev + test}
    (out / "manifest.json").write_text(json.dumps({"dev": [r["id"] for r in dev],
                                                   "test": [r["id"] for r in test]}, indent=1))
    (out / "truth_dev.json").write_text(json.dumps({r["id"]: r["truth"] for r in dev}, indent=1))
    (out / "truth_test.json").write_text(json.dumps({r["id"]: r["truth"] for r in test}, indent=1))
    (out / "paths.json").write_text(json.dumps({r["id"]: r["path"] for r in dev + test}, indent=1))
    summary = {k: H.sha256_file(out / k) for k in
               ("manifest.json", "truth_dev.json", "truth_test.json", "paths.json", "status.jsonl")}
    summary["examined"] = len(seen)
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary))


# --- v1 and v2 decisions ---------------------------------------------------------------

V1 = Params(5, 5, Fraction(8))          # presence2's frozen selection


class SafeLiterals:
    """Amendment 1 (12-21, before any dev2 result was seen): v1's `UpstreamLiterals` lets a
    decompression error escape as `AttributeError`/`zlib.error` (Python 3.10 tarfile on one gzip
    header) instead of classing it `unsupported-format`, which stops the run. v1's file is frozen,
    so the harness classes these errors here, for v1 and v2 alike; transient fetch errors still
    propagate."""

    ERRORS = (AttributeError, zlib.error, lzma.LZMAError, tarfile.TarError, ValueError)

    def __init__(self, up: UpstreamLiterals):
        self.up, self.failed = up, {}

    @property
    def log(self):
        return self.up.log

    def __call__(self, source: str) -> set[bytes]:
        if source in self.failed:
            raise self.failed[source]
        try:
            return self.up(source)
        except Unavailable:
            raise
        except self.ERRORS as e:
            self.up.log.append((source, "", "unsupported-format"))
            self.failed[source] = Unavailable("unsupported-format", f"{source}: {type(e).__name__}: {e}")
            raise self.failed[source]


def settings_grid() -> list[Settings]:
    g = cfg()["grid"]
    return [Settings(V1, G, N, tie) for G in g["G"] for N in g["N"] for tie in g["tie"]]


def skey(s: Settings) -> str:
    return f"G={s.G},N={s.N},tie={s.tie},path={s.path}"


def _row(ident: str, d) -> dict:
    return {"id": ident, "top_a": d.top_a, "top_b": d.top_b, "abstain_a": d.abstain_a,
            "abstain_b": d.abstain_b, "unconfirmed": d.unconfirmed,
            "candidates": [[c.source, c.rule, c.token] for c in d.candidates],
            "checks": [[ch.candidate.source, ch.status, len(ch.matched), str(ch.weight)] for ch in d.checks]}


def decisions(ctx: H.Ctx, ids: list[str], settings: list[Settings]) -> tuple[dict, dict]:
    """(v1 rows, {settings key: v2 rows}) for the given files."""
    up = SafeLiterals(UpstreamLiterals(ctx.archive, ctx.sources, cache_dir=ctx.work / "literals"))
    df = H.DfTable.load(ctx.work / "background" / "df.bin")
    generic = load_generic(ctx.work)
    paths = json.loads((ctx.work / "sample" / "paths.json").read_text())
    v1, v2 = {}, {skey(s): {} for s in settings}
    for n, ident in enumerate(ids):
        data = (ctx.work / "sample" / "samples" / f"{ident}.elf").read_bytes()
        try:
            strings = strings_of(data, elfread.parse(data))
        except elfread.ElfError:
            strings = None
        so = soname(data)
        if strings is None:
            empty = {"id": ident, "top_a": None, "top_b": None, "abstain_a": "not-elf", "abstain_b": "not-elf",
                     "unconfirmed": [], "candidates": [], "checks": []}
            v1[ident] = empty
            for s in settings:
                v2[skey(s)][ident] = empty
            continue
        v1[ident] = _row(ident, decide(strings, ctx.sources, up, df, V1))
        for s in settings:
            v2[skey(s)][ident] = _row(ident, decide2(strings, so, ctx.sources, up, df, generic, s,
                                                     paths.get(ident)))
        H.disk_guard()
        print(f"[{n + 1}/{len(ids)}] {ident[:12]}", flush=True)
    with open(ctx.work / "literals_log.jsonl", "a") as f:
        for row in up.log:
            f.write(json.dumps(row) + "\n")
    return v1, v2


def select(counts: dict[str, int], settings: list[Settings]) -> Settings:
    """Most correct (b); ties: smaller N, then weight, then larger G."""
    return max(settings, key=lambda s: (counts[skey(s)], -s.N, s.tie == "weight", s.G))


def cmd_dev(ctx: H.Ctx) -> None:
    ids = json.loads((ctx.work / "sample" / "manifest.json").read_text())["dev"]
    truth = json.loads((ctx.work / "sample" / "truth_dev.json").read_text())
    grid = settings_grid()
    v1, v2 = decisions(ctx, ids, grid)
    counts = {k: sum(1 for i in ids if rows[i]["top_b"] == truth[i]) for k, rows in v2.items()}
    best = select(counts, grid)
    ablation = Settings(best.params, best.G, best.N, best.tie, path=True)
    _v1, abl = decisions(ctx, ids, [ablation])
    rows = {"v1": v1, **v2, skey(ablation): abl[skey(ablation)]}
    (ctx.work / "dev_rows.json").write_text(json.dumps(rows))
    summary = {k: metrics([(int(r[i]["top_a"] == truth[i]), int(r[i]["top_b"] == truth[i]),
                            int(r[i]["top_a"] is not None), int(r[i]["top_b"] is not None)) for i in ids])
               for k, r in rows.items()}
    sel = {"G": best.G, "N": best.N, "tie": best.tie, "correct_b": counts[skey(best)], "n": len(ids)}
    (ctx.work / "dev_grid.json").write_text(json.dumps(summary, indent=1))
    (ctx.work / "dev_selected.json").write_text(json.dumps(sel, indent=1))
    print(json.dumps({"selected": sel, "v1": summary["v1"], "v2": summary[skey(best)],
                      "v2+path": summary[skey(ablation)]}, indent=1))


# --- test2 run and paired score (separate approval) -----------------------------------------

def frozen_settings(freeze: Path) -> Settings:
    fz = json.loads(freeze.read_text())["selected"]
    return Settings(V1, fz["G"], fz["N"], fz["tie"])


def cmd_run(ctx: H.Ctx, freeze: Path) -> None:
    s = frozen_settings(freeze)
    abl = Settings(s.params, s.G, s.N, s.tie, path=True)
    ids = json.loads((ctx.work / "sample" / "manifest.json").read_text())["test"]
    out = ctx.work / "run_test2.jsonl"
    done = [json.loads(l)["id"] for l in out.read_text().splitlines()] if out.exists() else []
    if done != ids[:len(done)]:
        raise SystemExit("run_test2.jsonl does not match the manifest order; refusing to resume")
    for i in ids[len(done):]:
        v1, v2 = decisions(ctx, [i], [s, abl])
        with open(out, "a") as f:
            f.write(json.dumps({"id": i, "v1": v1[i], "v2": v2[skey(s)][i], "v2_path": v2[skey(abl)][i]}) + "\n")


def metrics(rows: list[tuple[int, int, int, int]]) -> dict:
    return H.metrics(rows)


def stem(name: str) -> str:
    return re.sub(r"[-.]?[0-9][0-9.]*$", "", name)


def score_paired(pairs: list[tuple[int, int]], seed: str, reps: int = 2000) -> dict:
    """accuracy(second) - accuracy(first) with a paired row bootstrap (presence2's seed rule and
    percentile indices)."""
    n = len(pairs)
    point = (sum(b for _a, b in pairs) - sum(a for a, _b in pairs)) / n
    rng = random.Random(int.from_bytes(hashlib.sha256(f"{seed}|bootstrap-paired".encode()).digest()[:8], "big"))
    vals = []
    for _ in range(reps):
        draw = [pairs[rng.randrange(n)] for _ in range(n)]
        vals.append((sum(b for _a, b in draw) - sum(a for a, _b in draw)) / n)
    vals.sort()
    m = len(vals)
    lo, hi = vals[(25 * m) // 1000], vals[-(-975 * m // 1000) - 1]
    return {"diff": point, "ci95": [lo, hi], "reps": reps}


def cmd_score(ctx: H.Ctx) -> None:
    truth = json.loads((ctx.work / "sample" / "truth_test.json").read_text())
    res = [json.loads(l) for l in (ctx.work / "run_test2.jsonl").read_text().splitlines()]
    ids = json.loads((ctx.work / "sample" / "manifest.json").read_text())["test"]
    if [r["id"] for r in res] != ids:
        raise SystemExit("run rows do not cover the test manifest in order")
    seed = H.cfg()["hash"]["seed"]
    out = {}
    for side in ("v1", "v2", "v2_path"):
        rows = [(int(r[side]["top_a"] == truth[r["id"]]), int(r[side]["top_b"] == truth[r["id"]]),
                 int(r[side]["top_a"] is not None), int(r[side]["top_b"] is not None)) for r in res]
        abst: dict[str, int] = {}
        for r in res:
            k = r[side]["abstain_b"]
            if k:
                abst[k] = abst.get(k, 0) + 1
        out[side] = {"point": metrics(rows), "bootstrap": H.bootstrap(rows, seed), "abstain_b": abst,
                     "lineage_near_miss": [[r[side]["top_b"], truth[r["id"]]] for r in res
                                           if r[side]["top_b"] and r[side]["top_b"] != truth[r["id"]]
                                           and stem(r[side]["top_b"]) == stem(truth[r["id"]])]}
    pair = lambda a, b: [(int(r[a]["top_b"] == truth[r["id"]]), int(r[b]["top_b"] == truth[r["id"]])) for r in res]
    out["primary_v2b_minus_v1b"] = score_paired(pair("v1", "v2"), seed)
    out["ablation_v2path_minus_v2"] = score_paired(pair("v2", "v2_path"), seed)
    tiers: dict[str, int] = {}
    for r in res:
        top = r["v2"]["top_b"]
        if top:
            rule = next(c[1] for c in r["v2"]["candidates"] if c[0] == top)
            tiers[rule] = tiers.get(rule, 0) + 1
    out["v2_top_b_rule"] = tiers
    (ctx.work / "score_test2.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["stage1", "generic", "sample", "dev", "run", "score"])
    ap.add_argument("--work", type=Path)
    ap.add_argument("--keyring", type=Path)
    ap.add_argument("--from-status", type=Path)
    ap.add_argument("--freeze", type=Path)
    a = ap.parse_args(argv)
    if a.command == "stage1":
        print(json.dumps(stage1_record(), indent=1))
        return 0
    log(a.work, sys.argv)
    ctx = H.Ctx(a.work, a.keyring)
    {"generic": lambda: cmd_generic(ctx), "sample": lambda: cmd_sample(ctx, a.from_status),
     "dev": lambda: cmd_dev(ctx), "run": lambda: cmd_run(ctx, a.freeze), "score": lambda: cmd_score(ctx)}[a.command]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
