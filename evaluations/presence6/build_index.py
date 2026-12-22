"""Literals of every Debian source that ships a program or library -> 8-byte keys, one file per source.

  build_index.py WORK --cache PRESENCE5_WORK [--sample N] [--jobs J] [--max-mb M]

Each source tarball is downloaded, verified, streamed and deleted (engine.UpstreamLiterals). Kept per source:
WORK/literals3/<source>.lits (for the acceptance test) and WORK/keys/<source>.u64 (sorted keys, for the index).
A rerun skips finished sources. Go literals are left out: a Go file's strings are not separated, so they
cannot be looked up one by one, and engine 4 already reads the build path.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing as mp
import random
import shutil
import sys
import tempfile
import time
from array import array
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "evaluations"), str(REPO / "src")]

SEED = "presence6-pilot"
MIN_FREE = 3 << 30                          # stop when the host disk has less than this
HOST_DISK = Path("/mnt/c")                  # the WSL disk file grows there
_up = _keys = None


def key(s: bytes) -> int:
    return int.from_bytes(hashlib.blake2b(s, digest_size=8).digest(), "little")


def universe(ctx) -> list[str]:
    """Sources with a binary package that ships a file in a program or library directory, and an .orig."""
    eligible = ctx.with_eligible_path
    names = {b.source for b in ctx.packages.values() if b.package in eligible}
    return sorted(s for s in names if ctx.sources.orig(s))


def one(job: tuple[str, int]) -> dict:
    from binsbom.openworld.engine import Unavailable
    source, size = job
    out = _keys / (source + ".u64")
    t = time.monotonic()
    row = {"source": source, "bytes": size}
    try:
        lits = _up._cached(source)
        if isinstance(lits, Unavailable):
            row["failed"] = lits.reason
        else:
            out.write_bytes(array("Q", sorted({key(s) for s in lits})).tobytes())
            row["literals"] = len(lits)
    except Exception as e:                      # one odd source must not stop the build; it is counted
        row["failed"] = f"{type(e).__name__}: {e}"[:200]
    row["seconds"] = round(time.monotonic() - t, 2)
    return row


def main() -> int:
    global _up, _keys
    import openworld_round as R
    from binsbom.openworld.propose3 import UpstreamLiterals3
    ap = argparse.ArgumentParser()
    ap.add_argument("work", type=Path)
    ap.add_argument("--cache", type=Path, required=True, help="work directory that holds the archive indexes")
    ap.add_argument("--sample", type=int)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--max-mb", type=int, default=200)
    a = ap.parse_args()
    ctx = R.H.Ctx(a.cache, a.cache / "debian-archive-keyring.gpg")
    names = universe(ctx)
    if a.sample:
        names = random.Random(SEED).sample(names, a.sample)
    _keys = a.work / "keys"
    _keys.mkdir(parents=True, exist_ok=True)
    ctx.sources, ctx.archive.inrelease()        # read the indexes before the working directory moves
    ctx.archive.work = tmp = Path(tempfile.mkdtemp(prefix="presence6-", dir="/dev/shm"))    # tarballs stay in memory
    _up = UpstreamLiterals3(ctx.archive, ctx.sources, cache_dir=a.work / "literals3")
    jobs = [(s, sum(int(f[1]) for f in ctx.sources.orig(s).files)) for s in names
            if not (_keys / (s + ".u64")).exists()]
    small = [j for j in jobs if j[1] <= a.max_mb << 20]
    print(f"{len(names)} sources, {len(jobs)} to do, {len(jobs) - len(small)} over {a.max_mb} MB left out", flush=True)
    random.Random(SEED).shuffle(small)          # spreads the large ones: memory
    t = time.monotonic()
    done = 0
    try:
        with open(a.work / "build.jsonl", "a") as log, \
                mp.get_context("fork").Pool(a.jobs, maxtasksperchild=200) as pool:
            for row in pool.imap_unordered(one, small):
                log.write(json.dumps(row) + "\n")
                log.flush()
                done += 1
                if done % 500 == 0:
                    print(done, f"{time.monotonic() - t:.0f}s", flush=True)
                if HOST_DISK.exists() and shutil.disk_usage(HOST_DISK).free < MIN_FREE:
                    raise SystemExit(f"stopped after {done}: under {MIN_FREE >> 30} GB free on {HOST_DISK}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"finished {done} in {time.monotonic() - t:.0f}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
