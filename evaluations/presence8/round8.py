"""presence8: engine 6 = engine 5 + the role of its name, on fresh Alpine files (PLAN.md, PREREG_presence8.md).
The contained list of the plan failed on its dev files and is gone (DEV8.md, tag presence8-dev).

  round8.py stage1 --work W                 hashes frozen before any test package is opened
  round8.py sample --work W                 the Alpine origins after presence7's
  round8.py freeze --work W
  round8.py run    --work W --debian W6     (once; checks the freeze; resumes)
  round8.py score  --work W
  round8.py check  --work W

W holds presence7's index/, rows.tsv, openworld-pack.bin, status.jsonl (which origins it opened) and both its manifests.
Alpine reading, the order of origins and the truth are presence7's code.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "evaluations" / "presence7"), str(ROOT / "evaluations"), str(ROOT / "src")]
import alpine as P7                                                        # noqa: E402
from binsbom.openworld import core                                         # noqa: E402
from binsbom.openworld.gofile import is_go                                 # noqa: E402
from binsbom.openworld.role import BUILT_FROM, CONTAINS, role               # noqa: E402

H, R = P7.H, P7.R
HERE = Path(__file__).resolve().parent
C = json.loads((HERE / "round.json").read_text())
SEED = C["seed"]
ARM = C["arm"]


# --- system ------------------------------------------------------------------------------------------

def engine6(pv, data: bytes) -> dict:
    """Engine 5's name with its role, and the candidates whose source could not be fetched."""
    f = core.facts(data, with_exports=True, with_go=True)
    if f is None:
        return {"name": None, "abstain": "not-elf", "unfetched": [], "role": None, "share": None}
    d = core.decide(f, core.ENGINES[5], pv.ctx.sources, pv.up["v3"], pv.df, pv.generic, pv.up["go"], pv.gobg, pv.index)
    said, share = role(f, d, pv.index)
    return {"name": d.top_b, "abstain": d.abstain_b, "role": said, "share": None if share is None else str(share),
            "unfetched": [ch.candidate.source for ch in d.checks if ch.status in ("download-failed", "verify-failed")]}


def run_rows(provider, jobs: list[tuple[str, Path]], path: Path) -> None:
    """Appends one row per job. A row with an unfetched source is tried 3 times, each with a new provider."""
    done = [json.loads(line)["key"] for line in path.read_text().splitlines()] if path.exists() else []
    if done != [k for k, _p in jobs[:len(done)]]:
        raise SystemExit(f"{path.name} does not match the manifest order; refusing to resume")
    pv = provider()
    for n, (key, p) in enumerate(jobs[len(done):], len(done) + 1):
        row = engine6(pv, p.read_bytes())
        for tries in (2, 3):
            if row["unfetched"]:
                pv = provider()
                row = {**engine6(pv, p.read_bytes()), "tries": tries}
        with open(path, "a") as f:
            f.write(json.dumps({"key": key, **row}) + "\n")
        print(f"[{n}/{len(jobs)}]", flush=True)


# --- sample and score --------------------------------------------------------------------------------

def cmd_sample(w: Path) -> None:
    """The next 300 eligible origins of each stratum after the 320 that presence7 used."""
    order, truth = P7.strata(w)
    pkgs = P7.by_origin(w, ARM)
    log = w / "status.jsonl"                                       # starts as a copy of presence7's
    seen = {r["origin"]: r for r in map(json.loads, log.read_text().splitlines())}
    used = {x["origin"] for x in json.loads((w / "presence7_manifests.json").read_text())}
    (w / "files").mkdir(exist_ok=True)

    def draw(o):
        got = P7.pick(ARM, pkgs[o])
        rec = {"origin": o, "status": {ARM: got["status"]}}
        if "data" in got:
            ident = hashlib.sha256(got["data"]).hexdigest()
            (w / "files" / f"{ident}.elf").write_bytes(got["data"])
            rec["new"] = {k: got[k] for k in ("package", "version", "path")} | {"id": ident}
        return rec
    items = []
    for s, origins in order.items():
        eligible, i, need = [], 0, C["skip"] + C["test_role"]
        while len(eligible) < need and i < len(origins):
            chunk = origins[i:i + 16]
            i += 16
            with ThreadPoolExecutor(6) as pool:
                for rec in pool.map(draw, [o for o in chunk if o not in seen]):
                    seen[rec["origin"]] = rec
                    with open(log, "a") as f:
                        f.write(json.dumps(rec) + "\n")
            H.disk_guard()
            eligible += [o for o in chunk if "new" in seen[o]]
        got = eligible[C["skip"]:need]
        if used & set(got) or len(got) != C["test_role"]:
            raise SystemExit("the sample is short or overlaps presence7")
        items += [{"origin": o, "stratum": s, "truth": truth[o], "new": seen[o]["new"]} for o in got]
    (w / "role").mkdir(exist_ok=True)
    (w / "role" / "manifest.json").write_text(json.dumps(items, indent=1))
    print(json.dumps({"items": len(items), "origins_seen": len(seen)}))


def score(items: list[dict], rows: list[dict]) -> dict:
    by = {r["key"]: r for r in rows}
    part = {s: [x for x in items if x["stratum"] == s] for s in "AB"}
    name = lambda x: by[x["origin"]]["name"]                                                            # noqa: E731
    out = {"n": {s: len(v) for s, v in part.items()}, "A": {}, "B": {}}
    for kind in (BUILT_FROM, CONTAINS, "any"):
        said = lambda x: name(x) is not None and kind in ("any", by[x["origin"]]["role"])                  # noqa: E731
        quad = [(0, int(said(x) and name(x) in x["truth"]), 0, int(said(x))) for x in part["A"]]
        m, ci = H.metrics(quad), H.bootstrap(quad, SEED)["ci95"]
        out["A"][kind] = {"right": sum(q[1] for q in quad), "named": sum(q[3] for q in quad),
                          **{k: {"point": m[k + "_b"], "ci95": ci.get(k + "_b")} for k in ("accuracy", "precision")},
                          "names_wrong": [[x["origin"], name(x), x["truth"]] for x in part["A"] if said(x) and name(x) not in x["truth"]]}
        # no name because a source could not be fetched: counted as a false name, as in presence7
        false = [x for x in part["B"] if said(x) or kind != CONTAINS and name(x) is None and by[x["origin"]]["unfetched"]]
        out["B"][kind] = P7.rate([int(x in false) for x in part["B"]]) | {"names": [[x["origin"], name(x)] for x in false]}
    out["A"]["weakened"] = [x["origin"] for x in part["A"] if name(x) in x["truth"] and by[x["origin"]]["role"] == CONTAINS]
    a, b, d = out["A"][BUILT_FROM], out["B"][BUILT_FROM], C["decision"]
    good = a["named"] > 0 and Fraction(a["right"], a["named"]) >= Fraction(d["min_precision"])
    safe = Fraction(b["count"], b["n"]) <= Fraction(d["max_false"])
    out["decision"] = {"precision_ok": good, "false_names_ok": safe, "built_from_is_component_outside_debian": good and safe}
    return out


def cmd_run(w: Path, w6: Path) -> None:
    items = json.loads((w / "role" / "manifest.json").read_text())
    jobs = [(x["origin"], w / "files" / f"{x['new']['id']}.elf") for x in items]
    run_rows(lambda: P7.providers(w, w6)["v5"][0], jobs, w / "role" / "run.jsonl")


def cmd_score(w: Path) -> None:
    d = w / "role"
    items = json.loads((d / "manifest.json").read_text())
    rows = [json.loads(line) for line in (d / "run.jsonl").read_text().splitlines()]
    if [r["key"] for r in rows] != [x["origin"] for x in items]:
        raise SystemExit("run rows do not cover the manifest in order")
    out = score(items, rows)
    go = [is_go((w / "files" / f"{x['new']['id']}.elf").read_bytes()) for x in items]
    out["go_files"] = {s: sum(g for g, x in zip(go, items) if x["stratum"] == s) for s in "AB"}
    out["unfetched"] = [r["key"] for r in rows if r["unfetched"]]
    (d / "score.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


# --- freeze ------------------------------------------------------------------------------------------

def stage1(w: Path) -> dict:
    return {**{f: H.sha256_file(ROOT / f) for f in C["code_files"]}, **{f"work:{f}": H.sha256_file(w / f) for f in C["work_files"]}}


def frozen_sample(w: Path) -> dict:
    items = json.loads((w / "role" / "manifest.json").read_text())
    files = "".join(H.sha256_file(w / "files" / f"{x['new']['id']}.elf") for x in items)
    return {"manifest": H.sha256_file(w / "role" / "manifest.json"), "files": hashlib.sha256(files.encode()).hexdigest(),
            "n": len(items), "python_env": hashlib.sha256(R._pip_freeze().encode()).hexdigest()}


def check_stage1(w: Path) -> None:
    want, now = json.loads((HERE / "STAGE1_FREEZE.json").read_text()), stage1(w)
    if want != now:
        raise SystemExit(f"stage 1 differs: {sorted(k for k in want.keys() | now.keys() if want.get(k) != now.get(k))}")


def check(w: Path) -> None:
    check_stage1(w)
    if json.loads((HERE / "FREEZE_presence8.json").read_text()) != frozen_sample(w):
        raise SystemExit("the sample or the environment differs from FREEZE_presence8.json")
    print("freeze check passed", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["stage1", "sample", "freeze", "check", "run", "score"])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--debian", type=Path, help="run: directory with the Debian indexes and literal caches")
    ap.add_argument("--keyring", help="accepted and unused: scripts/verify_frozen.sh passes it to every round")
    a = ap.parse_args()
    w = a.work
    if a.command == "stage1":
        print(json.dumps(stage1(w), indent=1))
    elif a.command == "sample":
        check_stage1(w)
        cmd_sample(w)
    elif a.command == "freeze":
        check_stage1(w)
        (HERE / "FREEZE_presence8.json").write_text(json.dumps(frozen_sample(w), indent=1) + "\n")
    else:
        check(w)
        if a.command == "run":
            cmd_run(w, a.debian)
            check(w)
        elif a.command == "score":
            cmd_score(w)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
