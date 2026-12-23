"""presence8: engine 6 = engine 5 + role + contained list (PLAN.md, PREREG_presence8.md).

  round8.py archives --work W --set dev|test    fetch the -static packages of one split
  round8.py build    --work W --set dev|test    join archive members into files with known content
  round8.py dev      --work W                   the margin grid on the dev files
  round8.py stage1   --work W                   hashes frozen before any test package is opened
  round8.py sample   --work W                   test 1: the Alpine origins after presence7's
  round8.py freeze   --work W
  round8.py run      --work W --debian W6 --test role|built     (once; checks the freeze; resumes)
  round8.py score    --work W --test role|built
  round8.py check    --work W

W holds presence7's index/, rows.tsv, openworld-pack.bin and status.jsonl (which origins it opened). Alpine reading, the
order of origins and the truth are presence7's code.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import random
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "evaluations" / "presence7"), str(ROOT / "evaluations"), str(ROOT / "src")]
import alpine as P7                                                        # noqa: E402
from binsbom.openworld import contained, core, elfread, stream                # noqa: E402
from binsbom.openworld.gofile import GoBackground, is_go                   # noqa: E402
from binsbom.openworld.pack import Pack                                    # noqa: E402
from binsbom.openworld.strings import strings_of                           # noqa: E402
from devsecops.openworld_presence import GO_BACKGROUND, _no_go_literals      # noqa: E402

H, R = P7.H, P7.R
HERE = Path(__file__).resolve().parent
C = json.loads((HERE / "round.json").read_text())
SEED = C["seed"]
ARM = C["arm"]


# --- files with known content ------------------------------------------------------------------------

def ar_members(raw: bytes) -> Iterator[tuple[str, bytes]]:
    """Members of a GNU `ar` archive, without its symbol and name tables."""
    if raw[:8] != b"!<arch>\n":
        raise ValueError("not an ar archive")
    at, names = 8, b""
    while at + 60 <= len(raw):
        head = raw[at:at + 60]
        if head[58:] != b"`\n":
            raise ValueError("bad ar member header")
        name, size = head[:16].decode("latin-1").rstrip(), int(head[48:58])
        body = raw[at + 60:at + 60 + size]
        at += 60 + size + size % 2
        if name == "//":
            names = body
        elif name not in ("/", "/SYM64/"):
            if name[0] == "/":
                name = names[int(name[1:]):].split(b"\n", 1)[0].decode("latin-1")
            yield name.rstrip("/"), body


def is_object(data: bytes) -> bool:
    return elfread.is_elf(data) and data[4:6] == b"\x02\x01" and data[16:20] == b"\x01\x00\x3e\x00"      # REL, x86-64


def static_packages(w: Path) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for repo in ("main", "community"):
        raw = (w / "index" / f"{ARM}.{repo}.tar.gz").read_bytes()
        for p in P7.packages(P7.verify_index(raw, w / "index" / P7.C["key"]["name"]), repo):
            if p["name"].endswith("-static"):
                out.setdefault(p["origin"], []).append(p)
    return out


def split(origins: Iterable[str], which: str) -> list[str]:
    dev = lambda o: H.h(C["split_seed"], o)[0] % 3 == 0                                                 # noqa: E731
    return sorted((o for o in origins if dev(o) == (which == "dev")), key=lambda o: H.h(SEED, "archive", o))


def objects_of(p: dict) -> list[bytes]:
    raw = P7.fetch(f"https://{P7.HOST}/alpine/{ARM}/{p['repo']}/x86_64/{p['name']}-{p['version']}.apk")
    P7.apk_elves(raw, p["sum"])                                   # checks both hashes
    data = P7.members(raw, 2)[2]
    out = []
    for path, lib in sorted(stream.tar_files(io.BytesIO(data), lambda q: q.endswith(".a"))):
        if lib[:8] == b"!<arch>\n":
            out += [d for _n, d in ar_members(lib) if is_object(d)]
    return out


def cmd_archives(w: Path, which: str) -> None:
    """W/archives/<origin>.objs: the objects one after another, with their sizes in status_<set>.json."""
    _order, truth = P7.strata(w)
    static = static_packages(w)
    (w / "archives").mkdir(exist_ok=True)
    path = w / f"archives_{which}.json"
    done = json.loads(path.read_text()) if path.exists() else {}

    def one(o):
        packs = [p for p in static[o] if p["size"] <= C["max_static_bytes"]]
        if not packs:
            return o, {"status": "too-large", "sizes": []}
        objs = sorted({d for p in packs for d in objects_of(p)}, key=lambda d: hashlib.sha256(d).digest())
        (w / "archives" / f"{o}.objs").write_bytes(b"".join(objs))
        return o, {"status": "ok" if objs else "no-objects", "sizes": [len(d) for d in objs]}
    todo = [o for o in split((o for o in static if o in truth), which) if o not in done]
    with ThreadPoolExecutor(6) as pool:
        for o, rec in pool.map(one, todo):
            done[o] = rec
            H.disk_guard()
    path.write_text(json.dumps(done, indent=0))
    print(json.dumps(P7.count(r["status"] for r in done.values())))


def plan(known: list[str], unknown: list[str], which: str, i: int) -> tuple[list[str], random.Random]:
    """Origins of file i: 1 to 4 known ones; in every second file also one that Debian does not have."""
    rng = random.Random(H.h(SEED, "built", which, str(i)))
    got = rng.sample(known, rng.randint(1, min(4, len(known))))
    return got + ([rng.choice(unknown)] if i % 2 and unknown else []), rng


def link(objs: list[bytes]) -> bytes | None:
    """One ELF out of the objects. It cannot run and is never run: entry 0, symbols left unresolved."""
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        names = []
        for n, o in enumerate(objs):
            (Path(d) / f"{n}.o").write_bytes(o)
            names.append(f"{n}.o")
        (Path(d) / "list").write_text("\n".join(names))
        try:
            subprocess.run(["ld", "-m", "elf_x86_64", "-static", "--strip-all", "-e", "0", "--noinhibit-exec",
                            "--unresolved-symbols=ignore-all", "--allow-multiple-definition", "-o", "out", "@list"],
                           cwd=d, capture_output=True, timeout=300)
        except subprocess.TimeoutExpired:
            return None
        out = Path(d) / "out"
        return out.read_bytes() if out.exists() and out.stat().st_size else None


def file_strings(data: bytes) -> set[bytes]:
    try:
        return set(strings_of(data, elfread.parse(data)))
    except elfread.ElfError:
        return set()


def cmd_build(w: Path, which: str) -> None:
    _order, truth = P7.strata(w)
    status = json.loads((w / f"archives_{which}.json").read_text())
    ok = [o for o in split(status, which) if status[o]["status"] == "ok"]
    known, unknown = [o for o in ok if truth[o]], [o for o in ok if not truth[o]]
    out = w / f"built_{which}"
    (out / "sample" / "samples").mkdir(parents=True, exist_ok=True)       # the layout presence2/baselines.py reads

    def one(i):
        origins, rng = plan(known, unknown, which, i)
        parts = []
        for o in origins:
            raw, at, objs = (w / "archives" / f"{o}.objs").read_bytes(), 0, []
            for n in status[o]["sizes"]:
                objs.append(raw[at:at + n])
                at += n
            parts.append((o, rng.sample(objs, max(1, round(len(objs) * rng.uniform(0.3, 1))))))
        data = link([d for _o, objs in parts for d in objs])
        if data is None:
            return {"n": i, "failed": "ld", "origins": origins}
        there = file_strings(data)
        ident = hashlib.sha256(data).hexdigest()
        (out / "sample" / "samples" / f"{ident}.elf").write_bytes(data)
        return {"n": i, "id": ident, "strings": len(there), "parts": [
            {"origin": o, "truth": truth[o], "objects": len(objs),
             "strings": len(there & set().union(*map(file_strings, objs)))} for o, objs in parts]}
    items, failed, i, want = [], [], 0, C[f"{which}_built"]
    with ThreadPoolExecutor(4) as pool:
        while len(items) < want:
            batch = list(pool.map(one, range(i, i + 20)))
            i += 20
            H.disk_guard()
            items += [x for x in batch if "id" in x]
            failed += [x for x in batch if "id" not in x]
    items = items[:want]
    (out / "manifest.json").write_text(json.dumps({"items": items, "failed": failed}, indent=1))
    (out / "sample" / "manifest.json").write_text(json.dumps({"test": sorted({x["id"] for x in items})}))
    print(json.dumps({"files": len(items), "known": len(known), "unknown": len(unknown), "not_linked": len(failed)}))


# --- systems -----------------------------------------------------------------------------------------

def alone(w: Path):
    """The pack only, as shipped (presence7's `v5_pack_alone`)."""
    pack = Pack.load(w / "openworld-pack.bin")
    return SimpleNamespace(ctx=SimpleNamespace(sources=pack.sources), up={"v3": pack.literals_for, "go": _no_go_literals},
                           df=pack.df, generic=pack.generic, gobg=GoBackground.load(GO_BACKGROUND), index=pack.index)


def rule(margin: str) -> contained.Rule:
    return contained.Rule(Fraction(margin))


def engine6(pv, data: bytes, margins: list[str]) -> dict:
    """Engine 5's row and, per margin, the contents."""
    cfg = core.ENGINES[5]
    f = core.facts(data, with_exports=True, with_go=True)
    d = core.decide(f, cfg, pv.ctx.sources, pv.up["v3"], pv.df, pv.generic, pv.up["go"], pv.gobg, pv.index)
    out = {"v5": d.top_b, "abstain": d.abstain_b, "failed": d.top_b is None and any(
        ch.status in ("download-failed", "verify-failed") for ch in d.checks)}
    for m in margins:
        c = contained.contents(f, d, pv.index, pv.df, cfg.params, rule(m))
        out[m] = {"role": c.role, "share": None if c.share is None else str(c.share), "ambiguous": c.ambiguous,
                  "contains": [[x.source, len(x.matched), str(x.weight)] for x in c.contains],
                  "limit_reached": c.limit_reached}
    return out


def run_rows(pv, jobs: list[tuple[str, Path]], margins: list[str], path: Path) -> list[dict]:
    done = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    if [r["key"] for r in done] != [k for k, _p in jobs[:len(done)]]:
        raise SystemExit(f"{path.name} does not match the manifest order; refusing to resume")
    for n, (key, p) in enumerate(jobs[len(done):], len(done) + 1):
        done.append({"key": key, **engine6(pv, p.read_bytes(), margins)})
        with open(path, "a") as f:
            f.write(json.dumps(done[-1]) + "\n")
        print(f"[{n}/{len(jobs)}]", flush=True)
    return done


# --- scoring -----------------------------------------------------------------------------------------

def cluster_ratio(units: list[tuple[str, int]]) -> dict:
    """Share of hits among (cluster, hit) units; the CI resamples clusters (libraries)."""
    if not units:
        return {"hits": 0, "n": 0, "share": None, "ci95": None}
    by: dict[str, list[int]] = {}
    for c, x in units:
        by.setdefault(c, []).append(x)
    rows, rng, vals = [(sum(v), len(v)) for _c, v in sorted(by.items())], random.Random(H.h(SEED, "bootstrap")), []
    for _ in range(2000):
        got = [rows[rng.randrange(len(rows))] for _ in rows]
        vals.append(sum(a for a, _ in got) / sum(b for _, b in got))
    vals.sort()
    hits = sum(x for _c, x in units)
    return {"hits": hits, "n": len(units), "share": hits / len(units), "ci95": [vals[50], vals[1949]], "clusters": len(rows)}


def named_score(items: list[dict], names: dict[str, list[str]], k: int) -> dict:
    """names: file id -> names said to be in it. Precision over names; recall over the linked libraries Debian has."""
    prec, rec, rec_k, wrong = [], [], [], []
    for x in items:
        right = {t for p in x["parts"] if p["strings"] for t in p["truth"]}
        got = names[x["id"]]
        prec += [(n, int(n in right)) for n in got]
        wrong += [[n, [p["origin"] for p in x["parts"]]] for n in got if n not in right]
        for p in x["parts"]:
            if p["truth"] and p["strings"]:
                hit = (p["origin"], int(bool(set(p["truth"]) & set(got))))
                rec.append(hit)
                if p["strings"] >= k:
                    rec_k.append(hit)
    return {"precision": cluster_ratio(prec), "recall": cluster_ratio(rec), f"recall_{k}_strings": cluster_ratio(rec_k), "wrong": wrong}


def built_score(items: list[dict], rows: list[dict], margin: str, others: dict[str, dict[str, list[str]]] | None = None) -> dict:
    by, k = {r["key"]: r for r in rows}, core.V1_PARAMS.k
    listed = {i: [c[0] for c in r[margin]["contains"]] for i, r in by.items()}
    top = {i: [r["v5"]] if r["v5"] else [] for i, r in by.items()}
    amb = [(x, g) for x in items for g in by[x["id"]][margin]["ambiguous"]]
    holds = [bool(set(g) & {t for p in x["parts"] if p["strings"] for t in p["truth"]}) for x, g in amb]
    return {"contained_list": named_score(items, listed, k), "engine5": named_score(items, top, k),
            "engine6_all": named_score(items, {i: top[i] + listed[i] for i in by}, k),
            "ambiguous": {"groups": len(amb), "with_a_right_one": sum(holds)},
            "limit_reached": sum(r[margin]["limit_reached"] for r in rows),
            **{t: named_score(items, n, k) for t, n in (others or {}).items()}}


def choose(scores: dict[str, dict]) -> str | None:
    """Most libraries found by the contained list with precision >= 90%; ties go to the larger margin."""
    ok = [m for m, s in scores.items() if s["contained_list"]["precision"]["n"] and Fraction(
        s["contained_list"]["precision"]["hits"], s["contained_list"]["precision"]["n"]) >= Fraction(C["decision"]["min_precision"])]
    return max(ok, key=lambda m: (scores[m]["contained_list"]["recall"]["hits"], Fraction(m)), default=None)


def cmd_dev(w: Path) -> None:
    out = w / "built_dev"
    items = json.loads((out / "manifest.json").read_text())["items"]
    jobs = [(x["id"], out / "sample" / "samples" / f"{x['id']}.elf") for x in items]
    rows = run_rows(alone(w), jobs, C["margins"], out / "run.jsonl")
    scores = {m: built_score(items, rows, m) for m in C["margins"]}
    (out / "score.json").write_text(json.dumps(scores, indent=1))
    print("chosen margin:", choose(scores))


# --- test 1: the role on fresh Alpine files --------------------------------------------------------------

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


def role_score(items: list[dict], rows: list[dict], margin: str) -> dict:
    by = {r["key"]: r for r in rows}
    part = {s: [x for x in items if x["stratum"] == s] for s in "AB"}
    top = lambda x: by[x["origin"]]["v5"]                                                               # noqa: E731
    is_ = lambda x, role: top(x) is not None and by[x["origin"]][margin]["role"] == role                    # noqa: E731
    out = {"n": {s: len(v) for s, v in part.items()}, "A": {}, "B": {}}
    for role in (contained.BUILT_FROM, contained.CONTAINS, "any"):
        said = lambda x: top(x) is not None if role == "any" else is_(x, role)                             # noqa: E731
        quad = [(0, int(said(x) and top(x) in x["truth"]), 0, int(said(x))) for x in part["A"]]
        m, ci = H.metrics(quad), H.bootstrap(quad, SEED)["ci95"]
        out["A"][role] = {"right": sum(q[1] for q in quad), "named": sum(q[3] for q in quad),
                          "wrong": [[x["origin"], top(x), x["truth"]] for x in part["A"] if said(x) and top(x) not in x["truth"]],
                          **{k: {"point": m[k + "_b"], "ci95": ci.get(k + "_b")} for k in ("accuracy", "precision")}}
        # a failed download without a name counts as a false name, as in presence7
        named = [x for x in part["B"] if said(x) or role != contained.CONTAINS and by[x["origin"]]["failed"]]
        out["B"][role] = P7.rate([int(x in named) for x in part["B"]]) | {"names": [[x["origin"], top(x)] for x in named]}
    listed = lambda x: by[x["origin"]][margin]["contains"]                                              # noqa: E731
    out["contained_list"] = {s: {"files": sum(bool(listed(x)) for x in v), "names": [
        [x["origin"], top(x), [c[0] for c in listed(x)]] for x in v if listed(x)]} for s, v in part.items()}
    out["B"]["any_or_listed"] = P7.rate([int(top(x) is not None or bool(listed(x)) or by[x["origin"]]["failed"]) for x in part["B"]])
    a, b, d = out["A"][contained.BUILT_FROM], out["B"][contained.BUILT_FROM], C["decision"]
    good = a["named"] > 0 and Fraction(a["right"], a["named"]) >= Fraction(d["min_precision"])
    safe = Fraction(b["count"], b["n"]) <= Fraction(d["max_false"])
    out["decision"] = {"precision_ok": good, "false_names_ok": safe, "built_from_is_component_outside_debian": good and safe}
    return out


# --- the runs ----------------------------------------------------------------------------------------

def cmd_run(w: Path, w6: Path, test: str) -> None:
    if test == "role":
        items = json.loads((w / "role" / "manifest.json").read_text())
        jobs = [(x["origin"], w / "files" / f"{x['new']['id']}.elf") for x in items]
        run_rows(P7.providers(w, w6)["v5"][0], jobs, [C["margin"]], w / "role" / "run.jsonl")
        return
    out = w / "built_test"
    items = json.loads((out / "manifest.json").read_text())["items"]
    jobs = [(x["id"], out / "sample" / "samples" / f"{x['id']}.elf") for x in items]
    run_rows(alone(w), jobs, [C["margin"]], out / "run.jsonl")
    for tool in ("syft", "cve-bin-tool"):
        if not (out / f"baseline_{tool}.jsonl").exists():
            subprocess.run([sys.executable, str(ROOT / "evaluations/presence2/baselines.py"), tool, "--work", str(out)], check=True)


def tool_names(items: list[dict], rows: list[dict], sources) -> dict[str, list[str]]:
    """A tool's product name counts as the linked library when any source it maps to is one (lenient)."""
    right = {x["id"]: {t for p in x["parts"] if p["strings"] for t in p["truth"]} for x in items}
    return {r["id"]: sorted({min(sources.map_token(n) & right[r["id"]], default=n) for n in r["names"]}) for r in rows}


def cmd_score(w: Path, test: str) -> None:
    d = w / ("role" if test == "role" else "built_test")
    got = json.loads((d / "manifest.json").read_text())
    items = got if test == "role" else got["items"]
    rows = [json.loads(line) for line in (d / "run.jsonl").read_text().splitlines()]
    if [r["key"] for r in rows] != [x["origin"] if test == "role" else x["id"] for x in items]:
        raise SystemExit("run rows do not cover the manifest in order")
    if test == "role":
        out = role_score(items, rows, C["margin"])
        go = [is_go((w / "files" / f"{x['new']['id']}.elf").read_bytes()) for x in items]
        out["go_files"] = {s: sum(g for g, x in zip(go, items) if x["stratum"] == s) for s in "AB"}
    else:
        pack = Pack.load(w / "openworld-pack.bin")
        base = {t: tool_names(items, [json.loads(line) for line in (d / f"baseline_{t}.jsonl").read_text().splitlines()], pack.sources)
                for t in ("syft", "cve-bin-tool")}
        out = built_score(items, rows, C["margin"], base)
        p = out["contained_list"]["precision"]
        out["not_linked"] = len(got["failed"])
        out["decision"] = {"contains_ships": p["n"] > 0 and Fraction(p["hits"], p["n"]) >= Fraction(C["decision"]["min_precision"])}
    (d / "score.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


# --- freeze ------------------------------------------------------------------------------------------

def stage1(w: Path) -> dict:
    ld = subprocess.run(["ld", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    return {**{f: H.sha256_file(ROOT / f) for f in C["code_files"]}, "ld": ld,
            **{f"work:{f}": H.sha256_file(w / f) for f in C["work_files"]}}


def frozen_samples(w: Path) -> dict:
    role = json.loads((w / "role" / "manifest.json").read_text())
    built = json.loads((w / "built_test" / "manifest.json").read_text())["items"]
    files = [w / "files" / f"{x['new']['id']}.elf" for x in role] + \
            [w / "built_test" / "sample" / "samples" / f"{x['id']}.elf" for x in built]
    return {"role_manifest": H.sha256_file(w / "role" / "manifest.json"),
            "built_manifest": H.sha256_file(w / "built_test" / "manifest.json"),
            "files": hashlib.sha256("".join(map(H.sha256_file, files)).encode()).hexdigest(),
            "n": [len(role), len(built)], "python_env": hashlib.sha256(R._pip_freeze().encode()).hexdigest()}


def check_stage1(w: Path) -> None:
    want, now = json.loads((HERE / "STAGE1_FREEZE.json").read_text()), stage1(w)
    if want != now:
        raise SystemExit(f"stage 1 differs: {sorted(k for k in want.keys() | now.keys() if want.get(k) != now.get(k))}")


def check(w: Path) -> None:
    check_stage1(w)
    if json.loads((HERE / "FREEZE_presence8.json").read_text()) != frozen_samples(w):
        raise SystemExit("the samples or the environment differ from FREEZE_presence8.json")
    print("freeze check passed", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["archives", "build", "dev", "stage1", "sample", "freeze", "check", "run", "score"])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--debian", type=Path, help="run --test role: directory with the Debian indexes and literal caches")
    ap.add_argument("--set", choices=["dev", "test"], default="dev")
    ap.add_argument("--test", choices=["role", "built"])
    ap.add_argument("--keyring", help="accepted and unused: scripts/verify_frozen.sh passes it to every round")
    a = ap.parse_args()
    w = a.work
    if a.command in ("run", "score") and not a.test:
        ap.error("--test is needed")
    if a.command == "sample" or a.command in ("archives", "build") and a.set == "test":
        check_stage1(w)
    if a.command == "archives":
        cmd_archives(w, a.set)
    elif a.command == "build":
        cmd_build(w, a.set)
    elif a.command == "dev":
        cmd_dev(w)
    elif a.command == "stage1":
        print(json.dumps(stage1(w), indent=1))
    elif a.command == "sample":
        cmd_sample(w)
    elif a.command == "freeze":
        check_stage1(w)
        (HERE / "FREEZE_presence8.json").write_text(json.dumps(frozen_samples(w), indent=1) + "\n")
    elif a.command == "check":
        check(w)
    elif a.command == "run":
        check(w)
        cmd_run(w, a.debian, a.test)
        check(w)
    elif a.command == "score":
        check(w)
        cmd_score(w, a.test)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
