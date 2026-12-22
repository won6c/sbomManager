"""presence7: engine 5 from the shipped pack on Alpine files (PLAN.md, PREREG_presence7.md).

  alpine.py index  --work W                 fetch and verify the four package indexes (names only)
  alpine.py stage1 --work W                 hashes frozen before any test package is opened
  alpine.py sample --work W --set harness|test
  alpine.py freeze --work W
  alpine.py run    --work W --debian W6 --set harness|test     (test: once; checks the freeze; resumes)
  alpine.py score  --work W --set harness|test
  alpine.py check  --work W

W/rows.tsv holds Repology's (repository, source name, project) rows. Truth is a Debian 12 source of the same project.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "evaluations"), str(ROOT / "src")]
import openworld_round as R                                                # noqa: E402
from binsbom.openworld import core, elfread, spec, stream                     # noqa: E402
from binsbom.openworld.engine import eligible_path                         # noqa: E402
from binsbom.openworld.fetch import FetchError, download                   # noqa: E402
from binsbom.openworld.gofile import GoBackground, UpstreamLiteralsGo, is_go   # noqa: E402
from binsbom.openworld.pack import Pack                                    # noqa: E402
from binsbom.openworld.propose3 import UpstreamLiterals3                   # noqa: E402
from devsecops.openworld_presence import GO_BACKGROUND, _no_go_literals, with_fallback     # noqa: E402

H, H3 = R.H, R.H3
HERE = Path(__file__).resolve().parent
C = json.loads((HERE / "round.json").read_text())
HOST = "dl-cdn.alpinelinux.org"
NEW, OLD = C["arms"]["new"], C["arms"]["old"]
SEED = C["seed"]


# --- Alpine index and packages --------------------------------------------------------------------

def members(raw: bytes, n: int) -> list[bytes]:
    """The first n gzip members of `raw` as compressed bytes, then the rest."""
    out = []
    for _ in range(n):
        d = zlib.decompressobj(31)
        d.decompress(raw)
        if not d.eof:
            raise ValueError("incomplete gzip member")
        out.append(raw[:len(raw) - len(d.unused_data)])
        raw = d.unused_data
    return out + [raw]


def tar_member(gz: bytes, name: str) -> bytes:
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(gz)), mode="r:", ignore_zeros=True) as t:
        return t.extractfile(name).read()


def verify_index(raw: bytes, key: Path) -> str:
    """APKINDEX text once the signature over the rest of the file checks out."""
    sig, rest = members(raw, 1)
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "sig").write_bytes(tar_member(sig, ".SIGN.RSA." + key.name))
        (Path(d) / "data").write_bytes(rest)
        r = subprocess.run(["openssl", "dgst", "-sha1", "-verify", str(key), "-signature", f"{d}/sig", f"{d}/data"],
                           capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"index signature does not verify: {r.stdout}{r.stderr}")
    return tar_member(rest, "APKINDEX").decode()


def packages(text: str, repo: str) -> list[dict]:
    out = []
    for block in text.split("\n\n"):
        f = {line[0]: line[2:] for line in block.splitlines() if line[1:2] == ":"}
        if f.get("P") and f.get("o"):
            out.append({"name": f["P"], "version": f["V"], "origin": f["o"], "size": int(f["S"]), "sum": f["C"], "repo": repo})
    return out


def apk_elves(raw: bytes, checksum: str) -> list[tuple[str, bytes]]:
    """Eligible ELF files of an .apk whose control segment has the index's checksum."""
    _sig, control, data = members(raw, 2)
    if "Q1" + base64.b64encode(hashlib.sha1(control).digest()).decode() != checksum:
        raise ValueError("control segment differs from the index")
    info = dict(line.split(" = ", 1) for line in tar_member(control, ".PKGINFO").decode().splitlines() if " = " in line)
    if hashlib.sha256(data).hexdigest() != info["datahash"]:
        raise ValueError("data segment differs from .PKGINFO")
    return [(p, d) for p, d in stream.tar_files(io.BytesIO(data), eligible_path) if elfread.is_elf(d)]


def fetch(url: str) -> bytes:
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        download(url, Path(d) / "f", hosts=(HOST,))
        return (Path(d) / "f").read_bytes()


def by_origin(w: Path, arm: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for repo in ("main", "community"):
        raw = (w / "index" / f"{arm}.{repo}.tar.gz").read_bytes()
        for p in packages(verify_index(raw, w / "index" / C["key"]["name"]), repo):
            if not p["name"].endswith(tuple(C["excluded_suffixes"])):
                out.setdefault(p["origin"], []).append(p)
    return out


def pick(arm: str, pkgs: list[dict], prefer: tuple[str, str] | None = None) -> dict:
    """presence2's rule: least hash among packages with an eligible ELF, then least hash among its paths.
    `prefer`: (package, path) taken when it exists (the old arm looks for the file the new arm drew)."""
    order = sorted(pkgs, key=lambda p: H.h(SEED, p["name"]))
    if prefer:
        order.sort(key=lambda p: p["name"] != prefer[0])
    status = {}
    for p in order:
        if p["size"] > spec.MAX_DOWNLOAD_BYTES:
            status[p["name"]] = "too-large"
            continue
        try:
            raw = fetch(f"https://{HOST}/alpine/{arm}/{p['repo']}/x86_64/{p['name']}-{p['version']}.apk")
            elves = apk_elves(raw, p["sum"])
        except FetchError as e:
            if e.reason != "cap-exceeded" and not str(e).endswith("404"):
                raise                                              # transient: stop; a rerun resumes
            status[p["name"]] = f"not available: {e}"[:160]
            continue
        except (ValueError, zlib.error, stream.CapExceeded, stream.UnsupportedFormat) as e:
            status[p["name"]] = f"{type(e).__name__}: {e}"[:160]
            continue
        status[p["name"]] = f"{len(elves)} elf"
        if elves:
            wanted = [e for e in elves if prefer and (p["name"], e[0]) == prefer]
            path, data = wanted[0] if wanted else min(elves, key=lambda e: H.h(SEED, e[0]))
            return {"package": p["name"], "version": p["version"], "path": path, "data": data, "status": status}
    return {"status": status}


# --- truth and sample ------------------------------------------------------------------------------

def projects(w: Path) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, set]] = {}
    for line in (w / "rows.tsv").read_text().splitlines():
        repo, src, project = line.split("\t")
        out.setdefault(repo, {}).setdefault(src, set()).add(project)
    return out


def strata(w: Path):
    """(stratum -> ordered origins of the new arm, origin -> right Debian sources)."""
    pr = projects(w)
    debian: dict[str, set[str]] = {}
    for src, ps in pr["debian_12"].items():
        for p in ps:
            debian.setdefault(p, set()).add(src)
    names = pr[repology(NEW)]
    truth, out = {}, {"A": [], "B": []}
    for o in sorted(by_origin(w, NEW), key=lambda o: H.h(SEED, "origin", o)):
        if o in names:
            truth[o] = sorted(set().union(*(debian.get(p, set()) for p in names[o])))
            out["A" if truth[o] else "B"].append(o)
    return out, truth


def repology(arm: str) -> str:
    return "alpine_" + arm[1:].replace(".", "_")


def sample_dir(w: Path, which: str) -> Path:
    return w / which


def cmd_sample(w: Path, which: str) -> None:
    out = sample_dir(w, which)
    (out / "samples").mkdir(parents=True, exist_ok=True)
    order, truth = strata(w)
    new, old = by_origin(w, NEW), by_origin(w, OLD)
    skip, want = C["harness"], C["test"] if which == "test" else C["harness"]
    log = w / "status.jsonl"                                       # both sets: the order is one sequence
    seen = {r["origin"]: r for r in map(json.loads, log.read_text().splitlines())} if log.exists() else {}

    def draw(origin):
        got = pick(NEW, new[origin])
        rec = {"origin": origin, "status": {NEW: got["status"]}}
        if "data" in got:
            rec["new"] = keep(got)
            if origin in old:
                o = pick(OLD, old[origin], (got["package"], got["path"]))
                rec["status"][OLD] = o["status"]
                if "data" in o:
                    rec["old"] = keep(o)
        return rec

    def keep(got):
        ident = hashlib.sha256(got["data"]).hexdigest()
        (w / "files").mkdir(exist_ok=True)
        (w / "files" / f"{ident}.elf").write_bytes(got["data"])
        return {k: got[k] for k in ("package", "version", "path")} | {"id": ident}

    items = []
    for s, origins in order.items():
        need, eligible, i = (skip if which == "harness" else skip + want), [], 0
        while len(eligible) < need and i < len(origins):
            chunk = origins[i:i + 8]
            i += 8
            H.disk_guard()
            todo = [o for o in chunk if o not in seen]
            with ThreadPoolExecutor(4) as pool:
                for rec in pool.map(draw, todo):
                    seen[rec["origin"]] = rec
                    with open(log, "a") as f:
                        f.write(json.dumps(rec) + "\n")
            eligible += [o for o in chunk if "new" in seen[o]]
            print(f"{s}: {min(len(eligible), need)}/{need}", flush=True)
        eligible = eligible[:need]
        for o in eligible if which == "harness" else eligible[skip:]:
            items.append({"origin": o, "stratum": s, "truth": truth[o], "new": seen[o]["new"], "old": seen[o].get("old")})
    (out / "manifest.json").write_text(json.dumps(items, indent=1))
    lost = sum(not v.endswith(" elf") for r in seen.values() for a in r["status"].values() for v in a.values())
    print(json.dumps({"items": len(items), "with_old": sum(bool(x["old"]) for x in items), "origins_seen": len(seen),
                      "packages_not_readable": lost}))


# --- run -------------------------------------------------------------------------------------------

class Provider:
    """`Unavailable` passes through; anything odd in an archive is classed by H3.SafeLiterals."""

    def __init__(self, call):
        self.call, self.log = call, []

    def __call__(self, source):
        return self.call(source)


def providers(w: Path, w6: Path):
    pack = Pack.load(w / "openworld-pack.bin")
    ctx = H.Ctx(w6, w6 / "debian-archive-keyring.gpg")
    lits = H3.SafeLiterals(UpstreamLiterals3(ctx.archive, ctx.sources, cache_dir=w6 / "literals3"))
    go = H3.SafeLiterals(UpstreamLiteralsGo(ctx.archive, ctx.sources, cache_dir=w6 / "literals_go"))
    common = dict(ctx=SimpleNamespace(sources=pack.sources), df=pack.df, generic=pack.generic,
                  gobg=GoBackground.load(GO_BACKGROUND), index=pack.index)
    full = SimpleNamespace(up={"v3": Provider(with_fallback(pack, lits)), "go": go}, **common)
    alone = SimpleNamespace(up={"v3": Provider(pack.literals_for), "go": Provider(_no_go_literals)}, **common)
    return {"v4": (full, core.ENGINES[4]), "v5": (full, core.ENGINES[5]), "v5_pack_alone": (alone, core.ENGINES[5])}


def decide(systems, data: bytes, ident: str) -> dict:
    f = core.facts(data, with_exports=True, with_go=True)
    if f is None:
        none = {"id": ident, "top_a": None, "top_b": None, "abstain_a": "not-elf", "abstain_b": "not-elf",
                "unconfirmed": [], "candidates": [], "checks": []}
        return {k: none for k in systems}
    got: dict[int, dict] = {}                                     # literals are shared by systems with one provider
    return {k: R.decide_one(pv, f, cfg, "v3", ident, got.setdefault(id(pv), {})) for k, (pv, cfg) in systems.items()}


def cmd_run(w: Path, w6: Path, which: str) -> None:
    out = sample_dir(w, which)
    items = json.loads((out / "manifest.json").read_text())
    jobs = [(x["origin"], arm, x[arm]["id"]) for arm in ("new", "old") for x in items if x[arm]]
    path, again = out / "run.jsonl", out / "retry.jsonl"
    done = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    if [(r["origin"], r["arm"]) for r in done] != [j[:2] for j in jobs[:len(done)]]:
        raise SystemExit("run.jsonl does not match the manifest order; refusing to resume")

    def go_on(systems, todo, target):
        for n, (origin, arm, ident) in enumerate(todo):
            row = decide(systems, (w / "files" / f"{ident}.elf").read_bytes(), ident)
            with open(target, "a") as f:
                f.write(json.dumps({"id": f"{origin}|{arm}"}
                                   | {k: v for k, v in row.items()} | {"origin": origin, "arm": arm}) + "\n")
            H.disk_guard()
            print(f"[{n + 1}/{len(todo)}]", flush=True)
    go_on(providers(w, w6), jobs[len(done):], path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    tried = {json.loads(line)["id"] for line in again.read_text().splitlines()} if again.exists() else set()
    retry = set(to_retry(rows)) - tried
    print(f"{len(retry)} to retry", flush=True)
    go_on(providers(w, w6), [j for j in jobs if f"{j[0]}|{j[1]}" in retry], again)


def to_retry(rows: list[dict]) -> list[str]:
    return [r["id"] for r in rows if any(c[1] == "download-failed" for s in C["systems"] for c in r[s]["checks"])]


def with_retries(rows: list[dict], again: Path) -> list[dict]:
    better = {r["id"]: r for r in map(json.loads, again.read_text().splitlines())} if again.exists() else {}
    if set(to_retry(rows)) - better.keys():
        raise SystemExit("files with failed downloads were not run again: repeat `run`, which resumes")
    return [better.get(r["id"], r) for r in rows]


# --- score -----------------------------------------------------------------------------------------

def rate(flags: list[int]) -> dict:
    rows = [(0, 0, 0, x) for x in flags]
    return {"n": len(flags), "count": sum(flags), "share": sum(flags) / len(flags) if flags else None,
            "ci95": H.bootstrap(rows, SEED)["ci95"]["coverage_b"] if flags else None}


def score(items: list[dict], rows: list[dict], indexed: set[str], go: dict[str, bool]) -> dict:
    by = {(r["origin"], r["arm"]): r for r in rows}
    out = {}
    for arm in ("new", "old"):
        part = {s: [x for x in items if x["stratum"] == s and x[arm]] for s in "AB"}
        a = {"n": {s: len(v) for s, v in part.items()},
             "A_truth_in_pack": sum(bool(set(x["truth"]) & indexed) for x in part["A"]),
             "go_files": {s: sum(go[x[arm]["id"]] for x in v) for s, v in part.items()}}
        ok = lambda x, s: by[x["origin"], arm][s]["top_b"] in x["truth"]                                    # noqa: E731
        for s in C["systems"]:
            top = lambda x: by[x["origin"], arm][s]["top_b"]                                                # noqa: E731
            quad = [(0, int(ok(x, s)), 0, int(top(x) is not None)) for x in part["A"]]
            m, ci = H.metrics(quad), H.bootstrap(quad, SEED)["ci95"]
            rules: dict[str, int] = {}
            for x in part["A"]:
                if ok(x, s):
                    r = next(c[1] for c in by[x["origin"], arm][s]["candidates"] if c[0] == top(x))
                    rules[r] = rules.get(r, 0) + 1
            fails = [x["origin"] for x in part["A"] + part["B"] if R.failed(by[x["origin"], arm][s])]
            false = [x for x in part["B"] if top(x) is not None or x["origin"] in fails]
            a[s] = {"A": {k: {"point": m[k + "_b"], "ci95": ci.get(k + "_b")} for k in ("accuracy", "precision", "coverage")}
                    | {"right": sum(q[1] for q in quad), "named": sum(q[3] for q in quad), "right_by_proposer": rules,
                       "wrong": [[x["origin"], top(x), x["truth"]] for x in part["A"] if top(x) and not ok(x, s)],
                       "abstain": count(by[x["origin"], arm][s]["abstain_b"] for x in part["A"])},
                    "B": rate([int(x in false) for x in part["B"]])
                    | {"names": [[x["origin"], top(x)] for x in false]},
                    "failures": fails}
        a["A_v5_minus_v4"] = H3.score_paired([(int(ok(x, "v4")), int(ok(x, "v5"))) for x in part["A"]], SEED)
        out[arm] = a
    both = [x for x in items if x["stratum"] == "A" and x["old"]]
    right = lambda x, arm: int(by[x["origin"], arm]["v5"]["top_b"] in x["truth"])                           # noqa: E731
    out["A_new_minus_old_v5"] = {"n": len(both), **H3.score_paired([(right(x, "old"), right(x, "new")) for x in both], SEED)}
    d, v = C["decision"], out["new"]["v5"]
    p, b = v["A"]["right"], v["B"]
    good = v["A"]["named"] > 0 and Fraction(p, v["A"]["named"]) >= Fraction(d["min_precision"])
    safe = Fraction(b["count"], b["n"]) <= Fraction(d["max_false"])
    out["decision"] = {"precision_ok": good, "false_names_ok": safe, "names_as_components_outside_debian": good and safe}
    return out


def count(xs) -> dict[str, int]:
    out: dict[str, int] = {}
    for x in xs:
        if x:
            out[x] = out.get(x, 0) + 1
    return out


def cmd_score(w: Path, which: str) -> None:
    d = sample_dir(w, which)
    items = json.loads((d / "manifest.json").read_text())
    rows = with_retries([json.loads(line) for line in (d / "run.jsonl").read_text().splitlines()], d / "retry.jsonl")
    want = [(x["origin"], arm) for arm in ("new", "old") for x in items if x[arm]]
    if [(r["origin"], r["arm"]) for r in rows] != want:
        raise SystemExit("run rows do not cover the manifest in order")
    go = {i: is_go((w / "files" / f"{i}.elf").read_bytes()) for i in {x[a]["id"] for x in items for a in ("new", "old") if x[a]}}
    out = score(items, rows, set(Pack.load(w / "openworld-pack.bin").index.sources), go)
    (d / "score.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


# --- freeze ----------------------------------------------------------------------------------------

def stage1(w: Path) -> dict:
    return {**{f: H.sha256_file(ROOT / f) for f in C["code_files"]}, **{f"work:{f}": H.sha256_file(w / f) for f in C["work_files"]}}


def frozen_sample(w: Path) -> dict:
    items = json.loads((w / "test" / "manifest.json").read_text())
    ids = [x[a]["id"] for x in items for a in ("new", "old") if x[a]]
    return {"manifest": H.sha256_file(w / "test" / "manifest.json"),
            "files": hashlib.sha256("".join(H.sha256_file(w / "files" / f"{i}.elf") for i in ids).encode()).hexdigest(),
            "n": len(items), "python_env": hashlib.sha256(R._pip_freeze().encode()).hexdigest()}


def check_stage1(w: Path) -> None:
    want, now = json.loads((HERE / "STAGE1_FREEZE.json").read_text()), stage1(w)
    if want != now:
        raise SystemExit(f"stage 1 differs: {sorted(k for k in want.keys() | now.keys() if want.get(k) != now.get(k))}")


def check(w: Path) -> None:
    check_stage1(w)
    if json.loads((HERE / "FREEZE_presence7.json").read_text()) != frozen_sample(w):
        raise SystemExit("the sample or the environment differs from FREEZE_presence7.json")
    print("freeze check passed", flush=True)


def cmd_index(w: Path) -> None:
    (w / "index").mkdir(parents=True, exist_ok=True)
    key = w / "index" / C["key"]["name"]
    if not key.exists():
        download(f"https://alpinelinux.org/keys/{key.name}", key, hosts=("alpinelinux.org",))
    if H.sha256_file(key) != C["key"]["sha256"]:
        raise SystemExit("the signing key differs from round.json")
    for arm in (NEW, OLD):
        for repo in ("main", "community"):
            p = w / "index" / f"{arm}.{repo}.tar.gz"
            if not p.exists():
                p.write_bytes(fetch(f"https://{HOST}/alpine/{arm}/{repo}/x86_64/APKINDEX.tar.gz"))
        print(arm, len(by_origin(w, arm)), "origins, signatures verified")
    print({s: len(v) for s, v in strata(w)[0].items()})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["index", "stage1", "sample", "freeze", "check", "run", "score"])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--debian", type=Path, help="run: work directory with the Debian indexes and literal caches")
    ap.add_argument("--set", choices=["harness", "test"], default="harness")
    ap.add_argument("--keyring", help="accepted and unused: scripts/verify_frozen.sh passes it to every round")
    a = ap.parse_args()
    test = a.set == "test"
    if a.command == "index":
        cmd_index(a.work)
    elif a.command == "stage1":
        print(json.dumps(stage1(a.work), indent=1))
    elif a.command == "sample":
        if test:
            check_stage1(a.work)
        cmd_sample(a.work, a.set)
    elif a.command == "freeze":
        check_stage1(a.work)
        (HERE / "FREEZE_presence7.json").write_text(json.dumps(frozen_sample(a.work), indent=1) + "\n")
    elif a.command == "check":
        check(a.work)
    elif a.command == "run":
        if test:
            check(a.work)
        cmd_run(a.work, a.debian, a.set)
        if test:
            check(a.work)
    elif a.command == "score":
        if test:
            check(a.work)
        cmd_score(a.work, a.set)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
