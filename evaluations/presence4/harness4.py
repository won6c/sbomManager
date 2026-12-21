"""presence4: open-world v3 vs v2 on fresh files (evaluations/presence4/PLAN.md rev2).

    python evaluations/presence4/harness4.py stage1
    python evaluations/presence4/harness4.py sample --work W --keyring K --from-status P3/sample/status.jsonl
    python evaluations/presence4/harness4.py dev    --work W --keyring K
    python evaluations/presence4/harness4.py run    --work W --keyring K --freeze F      (test3; one run)
    python evaluations/presence4/harness4.py score  --work W --keyring K

Snapshot, keyring, fold, seed, order, pick rule, background df and generic table: presence2/3's,
unchanged. v2 = presence3's frozen setting with v1's literal provider; v3 = propose3 with lexer3's
provider (cache literals3/); v3-selfnames = v3's proposals and top-1 rule with v1's provider.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys

from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "evaluations" / "presence2"), str(ROOT / "evaluations" / "presence3")]

import harness as H                                                        # noqa: E402  (presence2)
import harness3 as H3                                                      # noqa: E402  (presence3)
from binsbom.openworld import elfread                                     # noqa: E402
from binsbom.openworld.engine import UpstreamLiterals                     # noqa: E402
from binsbom.openworld.propose2 import Settings, decide2                  # noqa: E402
from binsbom.openworld.propose3 import Settings3, UpstreamLiterals3, decide3  # noqa: E402
from binsbom.openworld.selfname import soname                             # noqa: E402
from binsbom.openworld.selfname2 import exports                           # noqa: E402
from binsbom.openworld.strings import strings_of                          # noqa: E402

CFG_PATH = HERE / "stage1.json"
V2 = Settings(H3.V1, G=10, N=10, tie="weight")      # presence3's frozen selection


def cfg() -> dict:
    return json.loads(CFG_PATH.read_text())


def stage1_record() -> dict:
    return {"stage1.json": H.sha256_file(CFG_PATH), **{f: H.sha256_file(ROOT / f) for f in cfg()["code_files"]}}


def log(work: Path, argv) -> None:
    work.mkdir(parents=True, exist_ok=True)
    with open(work / "commands.jsonl", "a") as f:
        f.write(json.dumps({"argv": list(argv), "stage1_record": stage1_record()}) + "\n")


# --- continuation sample (items 1001-1500) ---------------------------------------------

def cmd_sample(ctx: H.Ctx, from_status: Path | None) -> None:
    c = cfg()["sample"]
    seed = H.cfg()["hash"]["seed"]
    out = ctx.work / "sample"
    (out / "samples").mkdir(parents=True, exist_ok=True)
    status_path = out / "status.jsonl"
    if not status_path.exists():
        if from_status is None or H.sha256_file(from_status) != c["presence3_status_sha256"]:
            raise SystemExit("copy presence3's sample/status.jsonl (sha256 in stage1.json) with --from-status")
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
        raise SystemExit("items 1-1000 differ from presence2 + presence3 manifests")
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


# --- decisions ----------------------------------------------------------------------------

def grid() -> list[Settings3]:
    g = cfg()["grid"]
    return [Settings3(V2, tie, veto) for tie in g["tie"] for veto in g["veto"]]


def key3(s: Settings3) -> str:
    return f"tie={s.tie},veto={s.veto}"


def decisions(ctx: H.Ctx, ids: list[str], points: list[Settings3], selfnames: Settings3 | None):
    """{'v2': rows, 'v3:<key>': rows, 'v3sn': rows}."""
    up1 = H3.SafeLiterals(UpstreamLiterals(ctx.archive, ctx.sources, cache_dir=ctx.work / "literals"))
    up3 = H3.SafeLiterals(UpstreamLiterals3(ctx.archive, ctx.sources, cache_dir=ctx.work / "literals3"))
    df = H.DfTable.load(ctx.work / "background" / "df.bin")
    generic = H3.load_generic(ctx.work)
    out: dict[str, dict] = {"v2": {}, **{f"v3:{key3(s)}": {} for s in points}}
    if selfnames:
        out["v3sn"] = {}
    for n, ident in enumerate(ids):
        data = (ctx.work / "sample" / "samples" / f"{ident}.elf").read_bytes()
        try:
            strings = strings_of(data, elfread.parse(data))
        except elfread.ElfError:
            strings = None
        if strings is None:
            empty = {"id": ident, "top_a": None, "top_b": None, "abstain_a": "not-elf", "abstain_b": "not-elf",
                     "unconfirmed": [], "candidates": [], "checks": []}
            for k in out:
                out[k][ident] = empty
            continue
        so, syms = soname(data), exports(data)
        out["v2"][ident] = H3._row(ident, decide2(strings, so, ctx.sources, up1, df, generic, V2))
        for s in points:
            out[f"v3:{key3(s)}"][ident] = H3._row(ident, decide3(strings, so, syms, ctx.sources, up3, df, generic, s))
        if selfnames:
            out["v3sn"][ident] = H3._row(ident, decide3(strings, so, syms, ctx.sources, up1, df, generic, selfnames))
        H.disk_guard()
        print(f"[{n + 1}/{len(ids)}] {ident[:12]}", flush=True)
    with open(ctx.work / "literals_log.jsonl", "a") as f:
        for row in up1.log + up3.log:
            f.write(json.dumps(row) + "\n")
    return out


def select(counts: dict[str, int], points: list[Settings3]) -> Settings3:
    """Most correct (b); ties: weight, then veto off, then tier, then ratio."""
    order = {"weight": 3, "tier": 2, "ratio": 1}
    return max(points, key=lambda s: (counts[key3(s)], s.tie == "weight", not s.veto, order[s.tie]))


def _metrics(rows: dict, ids: list[str], truth: dict) -> dict:
    return H.metrics([(int(rows[i]["top_a"] == truth[i]), int(rows[i]["top_b"] == truth[i]),
                       int(rows[i]["top_a"] is not None), int(rows[i]["top_b"] is not None)) for i in ids])


def cmd_dev(ctx: H.Ctx) -> None:
    ids = json.loads((ctx.work / "sample" / "manifest.json").read_text())["dev"]
    truth = json.loads((ctx.work / "sample" / "truth_dev.json").read_text())
    points = grid()
    res = decisions(ctx, ids, points, None)
    counts = {key3(s): sum(1 for i in ids if res[f"v3:{key3(s)}"][i]["top_b"] == truth[i]) for s in points}
    best = select(counts, points)
    res["v3sn"] = decisions(ctx, ids, [], best)["v3sn"]
    (ctx.work / "dev_rows.json").write_text(json.dumps(res))
    summary = {k: _metrics(r, ids, truth) for k, r in res.items()}
    sel = {"tie": best.tie, "veto": best.veto, "correct_b": counts[key3(best)], "n": len(ids)}
    (ctx.work / "dev_grid.json").write_text(json.dumps(summary, indent=1))
    (ctx.work / "dev_selected.json").write_text(json.dumps(sel, indent=1))
    print(json.dumps({"selected": sel, "v2": summary["v2"], "v3": summary[f"v3:{key3(best)}"],
                      "v3sn": summary["v3sn"]}, indent=1))


def frozen(freeze: Path) -> Settings3:
    s = json.loads(freeze.read_text())["selected"]
    return Settings3(V2, s["tie"], s["veto"])


def cmd_run(ctx: H.Ctx, freeze: Path) -> None:
    s = frozen(freeze)
    ids = json.loads((ctx.work / "sample" / "manifest.json").read_text())["test"]
    out = ctx.work / "run_test3.jsonl"
    done = [json.loads(l)["id"] for l in out.read_text().splitlines()] if out.exists() else []
    if done != ids[:len(done)]:
        raise SystemExit("run_test3.jsonl does not match the manifest order; refusing to resume")
    for i in ids[len(done):]:
        r = decisions(ctx, [i], [s], s)
        with open(out, "a") as f:
            f.write(json.dumps({"id": i, "v2": r["v2"][i], "v3": r[f"v3:{key3(s)}"][i], "v3sn": r["v3sn"][i]}) + "\n")


def ecosystem(truth: str, path: str) -> str:
    """Fixed classification of the truth for the per-ecosystem table (stage1.json)."""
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
    if truth.startswith(("golang-", "rust-")):
        return "Go/Rust"
    return "other"


def cmd_score(ctx: H.Ctx) -> None:
    truth = json.loads((ctx.work / "sample" / "truth_test.json").read_text())
    paths = json.loads((ctx.work / "sample" / "paths.json").read_text())
    res = [json.loads(l) for l in (ctx.work / "run_test3.jsonl").read_text().splitlines()]
    ids = json.loads((ctx.work / "sample" / "manifest.json").read_text())["test"]
    if [r["id"] for r in res] != ids:
        raise SystemExit("run rows do not cover the test manifest in order")
    seed = H.cfg()["hash"]["seed"] + "|presence4"
    out = {}
    for side in ("v2", "v3", "v3sn"):
        rows = [(int(r[side]["top_a"] == truth[r["id"]]), int(r[side]["top_b"] == truth[r["id"]]),
                 int(r[side]["top_a"] is not None), int(r[side]["top_b"] is not None)) for r in res]
        abst: dict[str, int] = {}
        for r in res:
            k = r[side]["abstain_b"]
            if k:
                abst[k] = abst.get(k, 0) + 1
        out[side] = {"point": H.metrics(rows), "bootstrap": H.bootstrap(rows, seed), "abstain_b": abst,
                     "wrong": [[r[side]["top_b"], truth[r["id"]]] for r in res
                               if r[side]["top_b"] and r[side]["top_b"] != truth[r["id"]]]}
    pair = lambda a, b: [(int(r[a]["top_b"] == truth[r["id"]]), int(r[b]["top_b"] == truth[r["id"]])) for r in res]
    out["primary_v3_minus_v2"] = H3.score_paired(pair("v2", "v3"), seed)
    out["ablation_v3sn_minus_v2"] = H3.score_paired(pair("v2", "v3sn"), seed)
    out["ablation_v3_minus_v3sn"] = H3.score_paired(pair("v3sn", "v3"), seed)
    eco: dict[str, dict[str, int]] = {}
    for r in res:
        e = eco.setdefault(ecosystem(truth[r["id"]], paths[r["id"]]), {"n": 0, "v2": 0, "v3": 0, "v3sn": 0})
        e["n"] += 1
        for side in ("v2", "v3", "v3sn"):
            e[side] += int(r[side]["top_b"] == truth[r["id"]])
    out["per_ecosystem_right_b"] = eco
    rules: dict[str, int] = {}
    for r in res:
        top = r["v3"]["top_b"]
        if top:
            rule = next(c[1] for c in r["v3"]["candidates"] if c[0] == top)
            rules[rule] = rules.get(rule, 0) + 1
    out["v3_top_b_rule"] = rules
    (ctx.work / "score_test3.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["stage1", "sample", "dev", "run", "score"])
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
    {"sample": lambda: cmd_sample(ctx, a.from_status), "dev": lambda: cmd_dev(ctx),
     "run": lambda: cmd_run(ctx, a.freeze), "score": lambda: cmd_score(ctx)}[a.command]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
