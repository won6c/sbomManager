"""presence2 measurement harness (plan presence v2 rev3 §3). Rules live in stage1.json.

    python evaluations/presence2/harness.py <command> --work DIR --keyring FILE [--popcon FILE]

commands, in the frozen order:
    stage1      print the sha256 of stage1.json and of every code file (the freeze record)
    background  df table from the background fold                    (needs --popcon)
    sample      draw the 500 eligible items from the q3 fold
    dev         grid search on the 100 dev items -> dev_selected.json
    run         the frozen (D,k,theta) on the 400 test items -> run_test.jsonl   (no truth read)
    score       join run_test.jsonl with the test truth, metrics and bootstrap

Every invocation is appended to <work>/commands.jsonl. The runner (`run`) reads only
<work>/samples/<id>.elf and manifest.json; truth_test.json is read by `score` alone.
"""
from __future__ import annotations

import argparse
import array
import bisect
import functools
import gzip
import hashlib
import json
import random
import shutil
import subprocess
import sys
import time
from collections.abc import Mapping
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "src"))

from binsbom.openworld import elfread, spec, stream                       # noqa: E402
from binsbom.openworld.corroborate import Params, decide, df_key          # noqa: E402
from binsbom.openworld.debian import Binary, Sources, packages            # noqa: E402
from binsbom.openworld.engine import UpstreamLiterals, deb_elves, eligible_path  # noqa: E402
from binsbom.openworld.fetch import Archive, FetchError                   # noqa: E402
from binsbom.openworld.strings import strings_of                          # noqa: E402

CFG_PATH = HERE / "stage1.json"
EXCLUDED_SUFFIXES = ("-dbg", "-dbgsym", "-doc")
MIN_FREE = 15 << 30


def cfg() -> dict:
    return json.loads(CFG_PATH.read_text())


def h(*parts: str) -> bytes:
    return hashlib.sha256("|".join(parts).encode("utf-8")).digest()


def fold_of(source: str) -> str:
    return "background" if h("presence2-fold", source)[0] < 0xC0 else "q3"


def sha256_file(p: Path) -> str:
    d = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            d.update(chunk)
    return d.hexdigest()


def disk_guard(paths=("/mnt/c", "/")) -> None:
    for p in paths:
        if Path(p).exists() and shutil.disk_usage(p).free < MIN_FREE:
            raise SystemExit(f"stop: less than 15 GiB free on {p}")


# --- indexes ----------------------------------------------------------------------

class Ctx:
    def __init__(self, work: Path, keyring: Path):
        c = cfg()["snapshot"]
        if sha256_file(keyring) != cfg()["snapshot"]["keyring_sha256"]:
            raise SystemExit("keyring sha256 differs from stage1.json")
        self.work = work
        self.archive = Archive(c["timestamp"], c["suite"], keyring, work / "cache")
        self._sources = self._packages = self._paths = None

    @property
    def sources(self) -> Sources:
        if self._sources is None:
            self._sources = Sources(self.archive.index("main/source/Sources.xz"))
        return self._sources

    @property
    def packages(self) -> dict[str, Binary]:
        """Highest dpkg version per binary package name."""
        if self._packages is None:
            from devsecops.versions import dpkg_compare
            best: dict[str, Binary] = {}
            for b in packages(self.archive.index("main/binary-amd64/Packages.xz")):
                old = best.get(b.package)
                if old is None or dpkg_compare(b.version, old.version) > 0:
                    best[b.package] = b
            self._packages = best
        return self._packages

    @property
    def with_eligible_path(self) -> set[str]:
        """Binary packages with at least one Contents path that `eligible_path` accepts."""
        if self._paths is None:
            out: set[str] = set()
            for rel in ("main/Contents-amd64.gz", "main/Contents-all.gz"):
                sha, _ = self.archive.inrelease()[rel]
                p = self.archive.work / f"contents.{rel.replace('/', '_')}.{sha[:16]}"
                if not p.exists():
                    from binsbom.openworld.fetch import fetch_verified
                    fetch_verified([f"{self.archive.base}dists/{self.archive.suite}/{rel}"], sha, p)
                with gzip.open(p, "rt", encoding="utf-8", errors="surrogateescape") as f:
                    for line in f:
                        parts = line.rstrip("\n").rsplit(None, 1)
                        if len(parts) != 2 or not eligible_path(parts[0]):
                            continue
                        for sp in parts[1].split(","):
                            out.add(sp.rsplit("/", 1)[-1])
            self._paths = out
        return self._paths

    def eligible_elves(self, b: Binary) -> tuple[str, list[tuple[str, bytes]]]:
        """(status, elves) for one binary package under the frozen package rules.
        Transient failures raise FetchError (the caller stops)."""
        if b.size > spec.MAX_DOWNLOAD_BYTES:
            return "too-large", []
        if b.package not in self.with_eligible_path:
            return "no-eligible-path", []
        deb = self.archive.pool_file(b.filename, b.sha256)
        try:
            return "ok", list(deb_elves(deb))
        except stream.CapExceeded:
            return "cap-exceeded", []
        except (stream.UnsupportedFormat, EOFError):
            return "unsupported-format", []
        finally:
            deb.unlink(missing_ok=True)


def log_command(work: Path, argv: list[str], extra: dict | None = None) -> None:
    work.mkdir(parents=True, exist_ok=True)
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, text=True).stdout.strip())
    rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "argv": argv, "git": head, "dirty": dirty,
           "stage1_sha256": sha256_file(CFG_PATH), **(extra or {})}
    with open(work / "commands.jsonl", "a") as f:
        f.write(json.dumps(rec) + "\n")


# --- stage 1 record ---------------------------------------------------------------

def stage1_record() -> dict:
    c = cfg()
    return {"stage1.json": sha256_file(CFG_PATH),
            **{f: sha256_file(ROOT / f) for f in c["code_files"]}}


# --- background -------------------------------------------------------------------

def popcon_order(path: Path) -> list[str]:
    if sha256_file(path) != cfg()["popcon"]["sha256"]:
        raise SystemExit("popcon file sha256 differs from stage1.json")
    inst: dict[str, int] = {}
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith(("#", "-")):
                continue
            parts = line.split()
            if len(parts) >= 3 and parts[1] != "Total" and parts[2].isdigit():
                inst[parts[1]] = int(parts[2])
    return sorted(inst, key=lambda n: (-inst[n], n))


def background_packages(ctx: Ctx, popcon: Path) -> list[Binary]:
    pk = ctx.packages
    chosen = [pk[n] for n in popcon_order(popcon) if n in pk and fold_of(pk[n].source) == "background"]
    return chosen[:cfg()["background"]["packages"]]


def file_keys(data: bytes) -> set[int] | None:
    try:
        elf = elfread.parse(data)
    except elfread.ElfError:
        return None
    return {int.from_bytes(df_key(s), "big") for s in strings_of(data, elf)}


class DfTable(Mapping):
    """Sorted key/count arrays; lookups by bisect. Keys absent from the table have df 0 or 1."""

    def __init__(self, keys: array.array, counts: array.array):
        self._k, self._c = keys, counts

    @classmethod
    def load(cls, path: Path) -> "DfTable":
        raw = path.read_bytes()
        n = len(raw) // 12
        keys, counts = array.array("Q"), array.array("I")
        keys.frombytes(raw[:8 * n])
        counts.frombytes(raw[8 * n:])
        return cls(keys, counts)

    def save(self, path: Path) -> None:
        path.write_bytes(self._k.tobytes() + self._c.tobytes())

    def __getitem__(self, k: bytes) -> int:
        x = int.from_bytes(k, "big")
        i = bisect.bisect_left(self._k, x)
        if i < len(self._k) and self._k[i] == x:
            return self._c[i]
        raise KeyError(k)

    def __iter__(self):
        return (x.to_bytes(8, "big") for x in self._k)

    def __len__(self) -> int:
        return len(self._k)


def build_df(per_source: dict[str, set[int]]) -> DfTable:
    allkeys = array.array("Q")
    for keys in per_source.values():
        allkeys.extend(sorted(keys))
    ordered = sorted(allkeys)
    keys, counts = array.array("Q"), array.array("I")
    i = 0
    while i < len(ordered):
        j = i
        while j < len(ordered) and ordered[j] == ordered[i]:
            j += 1
        if j - i >= 2:
            keys.append(ordered[i])
            counts.append(j - i)
        i = j
    return DfTable(keys, counts)


def cmd_background(ctx: Ctx, popcon: Path) -> None:
    out = ctx.work / "background"
    (out / "keys").mkdir(parents=True, exist_ok=True)
    chosen = background_packages(ctx, popcon)
    listing = "".join(f"{b.package}\t{b.source}\t{b.version}\t{b.sha256}\n" for b in chosen)
    (out / "packages.tsv").write_text(listing)
    status_path = out / "status.jsonl"
    done = {json.loads(l)["package"] for l in status_path.read_text().splitlines()} if status_path.exists() else set()
    for i, b in enumerate(chosen):
        if b.package in done:
            continue
        disk_guard()
        st, elves = ctx.eligible_elves(b)
        keys: set[int] = set()
        bad = 0
        for _p, data in elves:
            k = file_keys(data)
            if k is None:
                bad += 1
            else:
                keys |= k
        a = array.array("Q", sorted(keys))
        (out / "keys" / f"{b.package}.keys").write_bytes(a.tobytes())
        with open(status_path, "a") as f:
            f.write(json.dumps({"package": b.package, "source": b.source, "status": st,
                                "elves": len(elves), "unparsed": bad, "keys": len(keys)}) + "\n")
        print(f"[{i + 1}/{len(chosen)}] {b.package} {st} elves={len(elves)} keys={len(keys)}", flush=True)
    per_source: dict[str, set[int]] = {}
    for b in chosen:
        a = array.array("Q")
        a.frombytes((out / "keys" / f"{b.package}.keys").read_bytes())
        per_source.setdefault(b.source, set()).update(a)
    table = build_df(per_source)
    table.save(out / "df.bin")
    summary = {"packages": len(chosen), "sources": len(per_source), "df_ge_2": len(table),
               "packages_tsv_sha256": sha256_file(out / "packages.tsv"), "df_bin_sha256": sha256_file(out / "df.bin")}
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary))


# --- sample -----------------------------------------------------------------------

def excluded(package: str) -> bool:
    return package.endswith(EXCLUDED_SUFFIXES)


def population(pk: dict[str, Binary], seed: str) -> list[str]:
    srcs = {b.source for b in pk.values() if fold_of(b.source) == "q3" and not excluded(b.package)}
    return sorted(srcs, key=lambda s: h(seed, s))


def pick(seed: str, per_binary: dict[str, list[tuple[str, bytes]]]) -> tuple[str, str, bytes] | None:
    """(package, path, bytes) under the frozen choice rule, or None when nothing is eligible."""
    with_elf = [p for p, elves in per_binary.items() if elves]
    if not with_elf:
        return None
    pkg = min(with_elf, key=lambda p: h(seed, p))
    path, data = min(per_binary[pkg], key=lambda e: h(seed, e[0]))
    return pkg, path, data


def cmd_sample(ctx: Ctx) -> None:
    c = cfg()
    seed, want = c["hash"]["seed"], c["sample"]["eligible_count"]
    out = ctx.work / "sample"
    (out / "samples").mkdir(parents=True, exist_ok=True)
    status_path = out / "status.jsonl"
    seen: dict[str, dict] = {}
    if status_path.exists():
        for line in status_path.read_text().splitlines():
            r = json.loads(line)
            seen[r["source"]] = r
    pk = ctx.packages
    by_source: dict[str, list[Binary]] = {}
    for b in pk.values():
        if not excluded(b.package):
            by_source.setdefault(b.source, []).append(b)
    for src in population(pk, seed):
        if len([r for r in seen.values() if r["eligible"]]) >= want:
            break
        if src in seen:
            continue
        disk_guard()
        per_binary, statuses = {}, {}
        for b in sorted(by_source[src], key=lambda x: x.package):
            st, elves = ctx.eligible_elves(b)          # FetchError propagates: stop, rerun resumes
            statuses[b.package] = st
            if elves:
                per_binary[b.package] = elves
        chosen = pick(seed, per_binary)
        rec = {"source": src, "eligible": chosen is not None, "binaries": statuses}
        if chosen:
            pkg, path, data = chosen
            ident = hashlib.sha256(data).hexdigest()
            (out / "samples" / f"{ident}.elf").write_bytes(data)
            rec.update(package=pkg, path=path, id=ident, version=pk[pkg].version, truth=pk[pkg].source)
        seen[src] = rec
        with open(status_path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        n = len([r for r in seen.values() if r["eligible"]])
        print(f"{src}: {'eligible' if chosen else 'not eligible'} ({n}/{want})", flush=True)
    rank = {s: i for i, s in enumerate(population(pk, seed))}
    items = sorted((r for r in seen.values() if r["eligible"]), key=lambda r: rank[r["source"]])[:want]
    if len(items) < want:
        raise SystemExit(f"only {len(items)} eligible items")
    dev, test = items[:c["sample"]["dev"]], items[c["sample"]["dev"]:]
    manifest = {"dev": [r["id"] for r in dev], "test": [r["id"] for r in test]}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1))
    (out / "truth_dev.json").write_text(json.dumps({r["id"]: r["truth"] for r in dev}, indent=1))
    (out / "truth_test.json").write_text(json.dumps({r["id"]: r["truth"] for r in test}, indent=1))
    (out / "detail_test.json").write_text(json.dumps(test, indent=1))
    summary = {k: sha256_file(out / k) for k in ("manifest.json", "truth_dev.json", "truth_test.json", "status.jsonl")}
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary))


# --- dev, run, score --------------------------------------------------------------

def grid() -> list[Params]:
    g = cfg()["grid"]
    return [Params(D, k, Fraction(t)) for D in g["D"] for k in g["k"] for t in g["theta"]]


def select(counts: dict[Params, int]) -> Params:
    """Most correct; ties: larger theta, then larger k, then smaller D."""
    return max(counts, key=lambda p: (counts[p], p.theta, p.k, -p.D))


def decisions_for(ctx: Ctx, ids: list[str], df: Mapping, params_list: list[Params]) -> dict[Params, dict[str, dict]]:
    up = UpstreamLiterals(ctx.archive, ctx.sources, cache_dir=ctx.work / "literals")
    out: dict[Params, dict[str, dict]] = {p: {} for p in params_list}
    for n, ident in enumerate(ids):
        data = (ctx.work / "sample" / "samples" / f"{ident}.elf").read_bytes()
        try:
            strings = strings_of(data, elfread.parse(data))
        except elfread.ElfError:
            strings = None
        for p in params_list:
            if strings is None:
                out[p][ident] = {"id": ident, "top_a": None, "top_b": None, "abstain_a": "not-elf",
                                 "abstain_b": "not-elf", "unconfirmed": [], "residue": None, "checks": []}
                continue
            d = decide(strings, ctx.sources, up, df, p)
            out[p][ident] = {"id": ident, "top_a": d.top_a, "top_b": d.top_b, "abstain_a": d.abstain_a,
                             "abstain_b": d.abstain_b, "unconfirmed": d.unconfirmed, "residue": d.residue,
                             "candidates": [[c.source, c.rule, c.token] for c in d.candidates],
                             "checks": [[ch.candidate.source, ch.status, len(ch.matched), str(ch.weight)]
                                        for ch in d.checks]}
        disk_guard()
        print(f"[{n + 1}/{len(ids)}] {ident[:12]}", flush=True)
    with open(ctx.work / "literals_log.jsonl", "a") as f:     # proves which .orig versions were used
        for row in up.log:
            f.write(json.dumps(row) + "\n")
    return out


def cmd_dev(ctx: Ctx) -> None:
    sample = ctx.work / "sample"
    ids = json.loads((sample / "manifest.json").read_text())["dev"]
    truth = json.loads((sample / "truth_dev.json").read_text())
    df = DfTable.load(ctx.work / "background" / "df.bin")
    params = grid()
    res = decisions_for(ctx, ids, df, params)
    counts = {p: sum(1 for i in ids if res[p][i]["top_b"] == truth[i]) for p in params}
    best = select(counts)
    rows = [{"D": p.D, "k": p.k, "theta": str(p.theta), "correct_b": counts[p],
             "correct_a": sum(1 for i in ids if res[p][i]["top_a"] == truth[i]),
             "top_b_given": sum(1 for i in ids if res[p][i]["top_b"])} for p in params]
    sel = {"D": best.D, "k": best.k, "theta": str(best.theta), "correct_b": counts[best], "n": len(ids)}
    (ctx.work / "dev_grid.json").write_text(json.dumps(rows, indent=1))
    (ctx.work / "dev_selected.json").write_text(json.dumps(sel, indent=1))
    print(json.dumps(sel))


def cmd_run(ctx: Ctx, freeze: Path, limit: int | None) -> None:
    fz = json.loads(freeze.read_text())
    p = Params(fz["D"], fz["k"], Fraction(fz["theta"]))
    ids = json.loads((ctx.work / "sample" / "manifest.json").read_text())["test"]
    if limit:
        ids = ids[:limit]
    df = DfTable.load(ctx.work / "background" / "df.bin")
    out = ctx.work / "run_test.jsonl"
    done = [json.loads(l)["id"] for l in out.read_text().splitlines()] if out.exists() else []
    if done != ids[:len(done)]:
        raise SystemExit("run_test.jsonl does not match the manifest order; refusing to resume")
    for i in ids[len(done):]:                      # one item at a time: a crash resumes where it stopped
        res = decisions_for(ctx, [i], df, [p])[p]
        with open(out, "a") as f:
            f.write(json.dumps(res[i]) + "\n")


def metrics(rows: list[tuple[int, int, int, int]]) -> dict:
    """rows: (correct_a, correct_b, given_a, given_b) per item."""
    n = len(rows)
    ca, cb = sum(r[0] for r in rows), sum(r[1] for r in rows)
    ga, gb = sum(r[2] for r in rows), sum(r[3] for r in rows)
    return {"n": n, "accuracy_a": ca / n, "accuracy_b": cb / n, "diff": (cb - ca) / n,
            "precision_a": ca / ga if ga else None, "precision_b": cb / gb if gb else None,
            "coverage_a": ga / n, "coverage_b": gb / n}


def bootstrap(rows: list[tuple[int, int, int, int]], seed: str, reps: int = 2000) -> dict:
    rng = random.Random(int.from_bytes(h(seed, "bootstrap")[:8], "big"))
    n = len(rows)
    reps_by: dict[str, list[float]] = {}
    skipped: dict[str, int] = {}
    for _ in range(reps):
        m = metrics([rows[rng.randrange(n)] for _ in range(n)])
        for k, v in m.items():
            if k == "n":
                continue
            if v is None:
                skipped[k] = skipped.get(k, 0) + 1
                continue
            reps_by.setdefault(k, []).append(v)
    ci = {}
    for k, vals in reps_by.items():
        vals.sort()
        m = len(vals)
        lo = vals[(25 * m) // 1000]                      # floor(0.025 m): 50 of 2000
        hi = vals[max(0, -(-975 * m // 1000) - 1)]      # ceil(0.975 m) - 1: 1949 of 2000
        ci[k] = [lo, hi]
    return {"reps": reps, "ci95": ci, "skipped": skipped}


def cmd_score(ctx: Ctx) -> None:
    truth = json.loads((ctx.work / "sample" / "truth_test.json").read_text())
    res = [json.loads(l) for l in (ctx.work / "run_test.jsonl").read_text().splitlines()]
    rows = [(int(r["top_a"] == truth[r["id"]]), int(r["top_b"] == truth[r["id"]]),
             int(r["top_a"] is not None), int(r["top_b"] is not None)) for r in res]
    abst = {}
    for r in res:
        for side in ("a", "b"):
            if r[f"abstain_{side}"]:
                key = f"{side}:{r['abstain_' + side]}"
                abst[key] = abst.get(key, 0) + 1
    resid = sorted(r["residue"] for r in res if r["residue"] is not None)
    q = (lambda f: resid[min(len(resid) - 1, int(f * len(resid)))]) if resid else (lambda f: None)
    out = {"point": metrics(rows), "bootstrap": bootstrap(rows, cfg()["hash"]["seed"]),
           "abstain": abst, "residue_quartiles": [q(0.25), q(0.5), q(0.75)]}
    (ctx.work / "score_test.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["stage1", "background", "sample", "dev", "run", "score"])
    ap.add_argument("--work", type=Path)
    ap.add_argument("--keyring", type=Path)
    ap.add_argument("--popcon", type=Path)
    ap.add_argument("--freeze", type=Path)
    ap.add_argument("--limit", type=int)
    a = ap.parse_args(argv)
    if a.command == "stage1":
        print(json.dumps(stage1_record(), indent=1))
        return 0
    log_command(a.work, sys.argv)
    ctx = Ctx(a.work, a.keyring)
    if a.command == "background":
        cmd_background(ctx, a.popcon)
    elif a.command == "sample":
        cmd_sample(ctx)
    elif a.command == "dev":
        cmd_dev(ctx)
    elif a.command == "run":
        cmd_run(ctx, a.freeze, a.limit)
    elif a.command == "score":
        cmd_score(ctx)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
