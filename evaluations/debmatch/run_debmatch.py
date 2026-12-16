"""Debian matcher measurement (PREREG_debmatch.md): freeze, run and score.

  python run_debmatch.py freeze     pull the images, pin digests, write FREEZE_debmatch.json (before any attempt)
  python run_debmatch.py run        one attempt into RUN_ROOT/attempt-<n>/
  python run_debmatch.py score      RESULTS_debmatch.md from the last allowed attempt

Q1  dpkg version ordering: src/devsecops/versions.py vs. `dpkg --compare-versions` in a pinned Debian 12
    container (the truth).
Q2  agreement with Grype on five Debian 12 images not used in development (Grype is not the truth).
Pure functions (pairs, strata, tables) are unit-tested in test_run_debmatch.py on synthetic data.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "src"))

RUN_ROOT = Path(os.path.expanduser("~/work/debmatch_run"))
TRACKER = Path(os.path.expanduser("~/work/external_out/debian_tracker.json"))
TRACKER_SHA256 = "071bc08d"                      # prefix recorded in the plan (§1); the full hash is frozen
GRYPE_VOLUME = "grype-db-measure"
ORACLE_IMAGE = "debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"
PY_IMAGE = "python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64"   # only runs the DB query
IMAGES = ["nginx:bookworm", "postgres:16-bookworm", "node:20-bookworm-slim", "ruby:3.3-slim-bookworm",
          "php:8.3-cli-bookworm"]
SEED = 20270109
N_PAIRS = 20000
PER_STRATUM = 500
TAGS = ("epoch", "tilde", "plus", "lead0", "norev", "none")
PEEKED = 300        # the first 300 sampled pairs were compared in a pre-freeze dry run (PREREG, disclosure 2)
EDGE = REPO / "evaluations/benchmarks/fixtures/versions/dpkg_edge.txt"
FROZEN_GLOBS = ["evaluations/debmatch/PREREG_debmatch.md", "evaluations/debmatch/run_debmatch.py",
                "evaluations/debmatch/test_run_debmatch.py", "src/devsecops/vulnmatch.py",
                "src/devsecops/versions.py", "src/devsecops/cdx.py", "src/devsecops/jsonio.py",
                "src/devsecops/labels.py", "src/devsecops/__init__.py", "ci/tools.lock.json",
                "evaluations/benchmarks/fixtures/versions/dpkg_edge.txt"]
GRYPE_DB_WANT = {"built": "2026-12-15T06:25:18Z", "schemaVersion": "v6.1.10"}


def load(p):
    return json.loads(Path(p).read_text())


def sha(p) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _img(tool):
    return load(REPO / "ci/tools.lock.json")[tool]["image"]


# ------------------------------------------------------------------ Q1 pairs (pure)

def version_pool(tracker: dict, release: str = "bookworm") -> list[str]:
    """Every repository version and fixed_version the tracker lists for the release; sorted, deduplicated."""
    out = set()
    for cves in tracker.values():
        for e in cves.values():
            b = (e.get("releases") or {}).get(release)
            if not b:
                continue
            for v in [*(b.get("repositories") or {}).values(), b.get("fixed_version")]:
                if isinstance(v, str) and v and not re.search(r"\s", v):
                    out.add(v)
    return sorted(out)


def tags(v: str) -> set[str]:
    t = set()
    if ":" in v:
        t.add("epoch")
    if "~" in v:
        t.add("tilde")
    if "+" in v:
        t.add("plus")
    if re.search(r"(^|[^0-9])0[0-9]", v.split(":", 1)[-1]):
        t.add("lead0")
    if "-" not in v.split(":", 1)[-1]:
        t.add("norev")
    return t or {"none"}


def strata() -> list[tuple[str, str]]:
    return [(a, b) for i, a in enumerate(TAGS) for b in TAGS[i:]]


def in_stratum(a: str, b: str, s: tuple[str, str]) -> bool:
    ta, tb = tags(a), tags(b)
    return (s[0] in ta and s[1] in tb) or (s[1] in ta and s[0] in tb)


def make_pairs(pool: list[str], seed: int = SEED, n: int = N_PAIRS, per: int = PER_STRATUM) -> list[tuple[str, str]]:
    """Stratified first (up to `per` pairs per tag stratum, all of them when fewer exist), then uniform random
    pairs until n. Pairs are ordered (a, b), a != b, unique. Deterministic for a given pool and seed."""
    rng = random.Random(seed)
    by_tag = {t: [v for v in pool if t in tags(v)] for t in TAGS}
    chosen: list[tuple[str, str]] = []
    seen: set = set()

    def add(a, b):
        if a != b and (a, b) not in seen:
            seen.add((a, b))
            chosen.append((a, b))
            return True
        return False
    for s in strata():
        p1, p2 = by_tag[s[0]], by_tag[s[1]]
        if not p1 or not p2:
            continue
        if len(p1) * len(p2) <= 4 * per:
            allp = [(a, b) for a in p1 for b in p2 if a != b]
            rng.shuffle(allp)
            got = 0
            for a, b in allp:
                if got >= per:
                    break
                got += add(*((a, b) if rng.random() < 0.5 else (b, a)))
            continue
        got, tries = 0, 0
        while got < per and tries < per * 50:
            tries += 1
            a, b = rng.choice(p1), rng.choice(p2)
            got += add(*((a, b) if rng.random() < 0.5 else (b, a)))
    limit = min(n, len(pool) * (len(pool) - 1))
    while len(chosen) < limit:
        add(rng.choice(pool), rng.choice(pool))
    return chosen[:n] if len(chosen) > n else chosen


def edge_pairs() -> list[tuple[str, str]]:
    out = []
    for line in EDGE.read_text().splitlines():
        p = line.split()
        if len(p) == 3:
            out.append((p[0], p[1]))
    return out


def ours_relation(a: str, b: str) -> str:
    from devsecops.versions import dpkg_compare
    try:
        c = dpkg_compare(a, b)
    except ValueError:
        return "E"
    return "<" if c < 0 else (">" if c > 0 else "=")


def pairs_text(pairs) -> str:
    return "".join(f"{a} {b}\n" for a, b in pairs)


ORACLE_SH = r'''set -u
while read -r a b; do
  dpkg --compare-versions "$a" lt "$b" 2>/dev/null; rc=$?
  if [ $rc -eq 0 ]; then r='<'
  elif [ $rc -ne 1 ]; then r='E'
  elif dpkg --compare-versions "$a" eq "$b" 2>/dev/null; then r='='
  else r='>'; fi
  printf '%s %s %s\n' "$a" "$b" "$r"
done < /w/pairs.txt > /w/oracle.txt
dpkg-query -W -f='${Version}\n' dpkg > /w/dpkg_version.txt
'''


# ------------------------------------------------------------------ freeze

def frozen_files() -> list[Path]:
    out = set()
    for g in FROZEN_GLOBS:
        for p in REPO.glob(g):
            if p.is_file() and "__pycache__" not in p.parts:
                out.add(p)
    return sorted(out)


def pip_freeze() -> list[str]:
    r = subprocess.run([sys.executable, "-m", "pip", "freeze", "--all"], capture_output=True, text=True, check=True)
    return sorted(l for l in r.stdout.splitlines() if l.strip())


def grype_db_status() -> dict:
    import urllib.parse as up
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{GRYPE_VOLUME}:/db:ro",
                        "-e", "GRYPE_DB_CACHE_DIR=/db", "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false",
                        _img("grype"), "db", "status", "-o", "json"], capture_output=True, text=True)
    if r.returncode == 125:
        raise DockerDaemonError("grype db status")
    d = json.loads(r.stdout or "{}")
    q = up.parse_qs(up.urlparse(d.get("from", "")).query)
    return {"built": d.get("built"), "schemaVersion": d.get("schemaVersion"),
            "archive_checksum": q.get("checksum", [None])[0]}


def _pairs_digest() -> tuple[str, int, int]:
    pairs = make_pairs(version_pool(load(TRACKER)))
    return hashlib.sha256(pairs_text(pairs).encode()).hexdigest(), len(pairs), len(edge_pairs())


def freeze_snapshot(images: dict) -> dict:
    d, n, ne = _pairs_digest()
    return {"files": {str(p.relative_to(REPO)): sha(p) for p in frozen_files()},
            "tracker_sha256": sha(TRACKER), "python": pip_freeze(),
            "tool_pins": {k: v.get("image") for k, v in load(REPO / "ci/tools.lock.json").items() if isinstance(v, dict)},
            "oracle_image": ORACLE_IMAGE, "py_image": PY_IMAGE, "images": images, "seed": SEED,
            "pairs_sha256": d, "pairs": n, "edge_pairs": ne,
            "grype_db": grype_db_status(), "run_root": str(RUN_ROOT)}


def freeze():
    f = HERE / "FREEZE_debmatch.json"
    if f.exists():
        sys.exit("refusing: FREEZE_debmatch.json exists")
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--", *FROZEN_GLOBS],
                           capture_output=True, text=True).stdout.strip()
    if dirty:
        sys.exit("refusing: frozen files are not committed:\n" + dirty)
    if not sha(TRACKER).startswith(TRACKER_SHA256):
        sys.exit("refusing: tracker snapshot is not the one in the plan")
    images = {}
    for ref in IMAGES:                     # pulled once to pin the digest; nothing is scanned here
        subprocess.run(["docker", "pull", "-q", ref], check=True, capture_output=True)
        dig = subprocess.run(["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", ref],
                             check=True, capture_output=True, text=True).stdout.strip()
        images[ref] = dig
    for ref in (ORACLE_IMAGE, PY_IMAGE):
        subprocess.run(["docker", "pull", "-q", ref], check=True, capture_output=True)
    snap = freeze_snapshot(images)
    if {k: snap["grype_db"][k] for k in GRYPE_DB_WANT} != GRYPE_DB_WANT:
        sys.exit(f"refusing: Grype DB in {GRYPE_VOLUME} is {snap['grype_db']}")
    snap["grype_db_file"] = grype_db_file_stats()
    if snap["grype_db_file"]["rows"] != snap["grype_db_file"]["raw_rows"]:
        sys.exit(f"refusing: duplicate (package, id) rows in the Grype DB: {snap['grype_db_file']}")
    snap["frozen_at_commit"] = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                                              capture_output=True, text=True).stdout.strip()
    f.write_text(json.dumps(snap, indent=2) + "\n")
    print("frozen", len(snap["files"]), "files,", snap["pairs"], "pairs at", snap["frozen_at_commit"])


def check_freeze():
    fz = load(HERE / "FREEZE_debmatch.json")
    now = freeze_snapshot(fz["images"])
    bad = [k for k in ("files", "tracker_sha256", "python", "tool_pins", "oracle_image", "py_image", "seed", "pairs_sha256",
                       "pairs", "edge_pairs", "grype_db", "run_root") if fz[k] != now[k]]
    if bad:
        sys.exit(f"refusing: differs from FREEZE_debmatch.json: {bad}")
    return fz


# ------------------------------------------------------------------ attempts (same rules as PREREG_v15)

def _attempts() -> list[dict]:
    p = RUN_ROOT / "attempts.jsonl"
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []


def _log_attempt(rec: dict):
    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    p = RUN_ROOT / "attempts.jsonl"
    if not p.exists():
        os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644))
    with open(p, "a") as f:
        f.write(json.dumps(rec) + "\n")


def ledger_ok(events: list[dict]) -> str | None:
    expect_n, open_n, prev_exit = 1, None, None
    for e in events:
        if e.get("event") == "start":
            if open_n is not None or e.get("attempt") != expect_n or (expect_n == 2 and prev_exit != 125) or expect_n > 2:
                return f"illegal start: {e}"
            open_n = expect_n
        elif e.get("event") == "end":
            if e.get("attempt") != open_n:
                return f"end without start: {e}"
            prev_exit, open_n, expect_n = e.get("exit"), None, expect_n + 1
        else:
            return f"unknown event: {e}"
    return "an attempt never ended" if open_n is not None else None


def next_attempt() -> tuple[int, Path]:
    ev = _attempts()
    err = ledger_ok(ev)
    if err:
        sys.exit("refusing: attempts.jsonl " + err)
    ends = [a for a in ev if a.get("event") == "end"]
    if ends and (len(ends) >= 2 or ends[-1].get("exit") != 125):
        sys.exit("refusing: the measurement already has its attempt(s): " + json.dumps(ends))
    n = len(ends) + 1
    d = RUN_ROOT / f"attempt-{n}"
    if d.exists():
        sys.exit(f"refusing: {d} exists")
    return n, d


def raw_manifest(d: Path) -> dict:
    return {str(p.relative_to(d)): sha(p) for p in sorted(d.rglob("*")) if p.is_file() and p.name != "raw_manifest.json"}


class DockerDaemonError(RuntimeError):
    pass


def _run(cmd: list[str], log, ok=(0,), **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    print(json.dumps({"cmd": cmd[:8], "rc": r.returncode, "stderr": (r.stderr or "")[-2000:]}), file=log, flush=True)
    if cmd[0] == "docker" and r.returncode == 125:
        raise DockerDaemonError(" ".join(cmd[:4]))
    if r.returncode not in ok:
        raise RuntimeError(f"{' '.join(cmd[:4])} exited {r.returncode}")
    return r


# ------------------------------------------------------------------ run

def run_q1(A: Path, log):
    Q = A / "q1"
    Q.mkdir()
    pairs = make_pairs(version_pool(load(TRACKER)))
    edges = edge_pairs()
    (Q / "pairs.txt").write_text(pairs_text(pairs + edges))
    (Q / "split.json").write_text(json.dumps({"sampled": len(pairs), "edge": len(edges)}))
    _run(["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
          "-v", f"{Q}:/w", ORACLE_IMAGE, "sh", "-c", ORACLE_SH], log)
    (Q / "ours.txt").write_text("".join(f"{a} {b} {ours_relation(a, b)}\n" for a, b in pairs + edges))


DUMP_PY = r"""
import hashlib, json, sys
sys.path.insert(0, "/src")
from devsecops.vulnmatch import grype_records
h = hashlib.sha256()
with open("/db/6/vulnerability.db", "rb") as f:
    for b in iter(lambda: f.read(1 << 20), b""):
        h.update(b)
recs = grype_records("/db/6/vulnerability.db", "debian", "12")
import sqlite3
con = sqlite3.connect("file:/db/6/vulnerability.db?mode=ro&immutable=1", uri=True)
raw = 0
for t in ("affected_package_handles", "unaffected_package_handles"):
    raw += con.execute(f"select count(*) from {t} where operating_system_id in "
                       "(select id from operating_systems where name='debian' and major_version='12')").fetchone()[0]
if sys.argv[3] == "stats":
    print(json.dumps({"sha256": h.hexdigest(), "rows": len(recs), "raw_rows": raw}))
    sys.exit(0)
with open("/out/grype_records.jsonl", "w") as f:
    for (pkg, vid), r in sorted(recs.items()):
        f.write(json.dumps({"pkg": pkg, "id": vid, **r}) + "\n")
with open("/out/grype_db_file.json", "w") as f:
    json.dump({"sha256": h.hexdigest(), "rows": len(recs), "raw_rows": raw}, f)
import os
for n in ("grype_records.jsonl", "grype_db_file.json"):
    os.chown("/out/" + n, int(sys.argv[1]), int(sys.argv[2]))
"""


def grype_db_file_stats() -> dict:
    """sha256 of the SQLite file and its Debian 12 row counts (unique keys and raw rows), read in place."""
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{GRYPE_VOLUME}:/db:ro",
                        "-v", f"{REPO / 'src'}:/src:ro", PY_IMAGE, "python", "-I", "-c", DUMP_PY, "0", "0", "stats"],
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def dump_grype_records(A: Path, fz: dict, log):
    """Read the Debian 12 rows of the frozen DB in place (volume mounted read-only), with the frozen
    vulnmatch.grype_records, in a pinned Python container: the 3.8 GB file is never copied."""
    # root inside the container: the volume's db directory is root-only (mounted read-only); outputs are
    # handed back to the calling user
    _run(["docker", "run", "--rm", "--network", "none", "-v", f"{GRYPE_VOLUME}:/db:ro",
          "-v", f"{REPO / 'src'}:/src:ro", "-v", f"{A}:/out", PY_IMAGE, "python", "-I", "-c", DUMP_PY,
          str(os.getuid()), str(os.getgid()), "dump"], log)
    got = load(A / "grype_db_file.json")
    if got != fz["grype_db_file"]:
        raise RuntimeError(f"Grype DB file differs from the freeze: {got} vs {fz['grype_db_file']}")


def run_q2(A: Path, fz: dict, log):
    from devsecops.vulnmatch import build_db, match
    db = build_db(load(TRACKER), None, ("bookworm",), [{"file": str(TRACKER), "sha256": fz["tracker_sha256"]}])
    (A / "ourdb.json").write_text(json.dumps(db))
    dump_grype_records(A, fz, log)
    U = f"{os.getuid()}:{os.getgid()}"
    for i, ref in enumerate(IMAGES):
        D = A / "q2" / f"img{i}"
        D.mkdir(parents=True)
        dig = fz["images"][ref]
        (D / "image.json").write_text(json.dumps({"ref": ref, "digest": dig}))
        _run(["docker", "save", dig, "-o", str(D / "image.tar")], log)
        try:
            _run(["docker", "run", "--rm", "--network", "none", "--user", U, "--tmpfs", "/tmp:rw,exec,mode=1777",
                  "-e", "HOME=/tmp", "-e", "SYFT_CHECK_FOR_APP_UPDATE=false", "-v", f"{D}:/out", _img("syft"),
                  "docker-archive:/out/image.tar", "-o", "cyclonedx-json=/out/syft.cdx.json"], log)
        finally:
            (D / "image.tar").unlink(missing_ok=True)
        _run(["docker", "run", "--rm", "--network", "none", "-v", f"{GRYPE_VOLUME}:/db:ro", "-e", "GRYPE_DB_CACHE_DIR=/db",
              "-e", "GRYPE_DB_AUTO_UPDATE=false", "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false",
              "-e", "GRYPE_INCLUDE_MATCHER_SUPPRESSIONS=true", "-v", f"{D}:/in",
              _img("grype"), "sbom:/in/syft.cdx.json", "-o", "json", "--file", "/in/grype.json"], log)
        (D / "ours.json").write_text(json.dumps(match(load(D / "syft.cdx.json"), db)))


def run():
    """The attempt is allocated and its start line written before anything else is opened (the ledger is the
    only file read). Everything after that, including the freeze check, runs inside one try/finally that
    always writes the manifest and the end line, so a failed preflight is a failed, reported attempt."""
    n, A = next_attempt()
    _log_attempt({"event": "start", "attempt": n, "time": time.time(), "argv": sys.argv})
    rc, man_sha = 1, None
    try:
        A.mkdir(parents=True)
        with open(A / "run.log", "w") as log:
            try:
                try:
                    fz = check_freeze()
                except SystemExit as e:
                    raise RuntimeError(f"preflight: {e}") from None
                print(json.dumps({"commit": fz["frozen_at_commit"],
                                  "freeze_sha256": sha(HERE / "FREEZE_debmatch.json")}), file=log, flush=True)
                run_q1(A, log)
                run_q2(A, fz, log)
                rc = 0
            except DockerDaemonError as e:
                rc = 125
                print("docker daemon error:", e, file=log)
            except Exception as e:  # any other failure ends the measurement as failed
                rc = 1
                print("failed:", repr(e), file=log)
    finally:
        try:
            if A.is_dir():
                (A / "raw_manifest.json").write_text(json.dumps(raw_manifest(A), indent=2))
                man_sha = sha(A / "raw_manifest.json")
        except Exception:
            man_sha = None
        finally:
            if man_sha is None:
                rc = 1                         # no manifest: a failed attempt, never success, never a 125 retry
            _log_attempt({"event": "end", "attempt": n, "time": time.time(), "exit": rc,
                          "raw_manifest_sha256": man_sha})
    print("attempt", n, "exit", rc)
    return rc


# ------------------------------------------------------------------ scoring (pure)

def q1_table(rows: list[tuple[str, str, str, str]], n_sampled: int) -> dict:
    """rows: (a, b, oracle, ours) in pairs.txt order; the first n_sampled are the sampled set, the rest edge."""
    def part(rs):
        bad = [r for r in rs if r[2] != r[3]]
        return {"n": len(rs), "agree": len(rs) - len(bad), "disagreements": bad,
                "oracle": dict(Counter(r[2] for r in rs)), "oracle_errors": sum(r[2] == "E" for r in rs)}
    sampled, edge = rows[:n_sampled], rows[n_sampled:]
    per = {}
    for s in strata():
        rs = [r for r in sampled if in_stratum(r[0], r[1], s)]
        if rs:
            p = part(rs)
            per["×".join(s)] = {"n": p["n"], "agree": p["agree"]}
    return {"sampled": part(sampled), "unpeeked": part(sampled[PEEKED:]), "edge": part(edge), "strata": per}


def _searched(m: dict) -> str | None:
    return ((m.get("matchDetails") or [{}])[0].get("searchedBy") or {}).get("package", {}).get("name")


NS = "debian:distro:debian:12"


def unit(matches: list) -> list:
    """The registered unit: artifact type deb, namespace exactly debian:distro:debian:12."""
    return [m for m in matches or [] if m.get("artifact", {}).get("type") == "deb"
            and m.get("vulnerability", {}).get("namespace") == NS]


def _keys(ms: list) -> set:
    return {(m["artifact"].get("name"), m["artifact"].get("version"), m["vulnerability"]["id"]) for m in ms}


def split_linux(ms: list) -> tuple[list, int]:
    """Matches whose searched source is `linux` are reported apart (PREREG); returns (the rest, unique keys apart)."""
    keep = [m for m in ms if _searched(m) != "linux"]
    return keep, len(_keys([m for m in ms if _searched(m) == "linux"]))


def q2_image(ours: dict, grype: dict, recs: dict, db: dict, inclusive: bool = False) -> dict:
    """Registered table (inclusive=False): TEMP ids and the linux source set apart. Sensitivity table
    (inclusive=True): our TEMP rows and linux matches included on both sides. The agreement columns and linux
    count unique keys; temp / undetermined / not_assessed / kernel_headers are raw counts (PREREG). The
    identities ours = both + ours-only + suppressed and grype = both + grype-only are asserted."""
    from devsecops.vulnmatch import compare
    o = unit(ours.get("matches")) + (unit(ours.get("temp")) if inclusive else [])
    g, gi = unit(grype.get("matches")), unit(grype.get("ignoredMatches"))
    ol = gl = 0
    if not inclusive:
        o, ol = split_linux(o)
        g, gl = split_linux(g)
        gi, _ = split_linux(gi)
    c = compare({"matches": o}, {"matches": g, "ignoredMatches": gi}, recs, db)
    sup = sum(1 for r in c["disagreements"] if r["cause"] == "grype-suppressed")
    no, ng = len(_keys(o)), len(_keys(g))
    if no != c["both"] + c["ours_only"] or ng != c["both"] + c["grype_only"]:
        raise ValueError(f"count identity broken: ours {no}, grype {ng}, {c['both']}/{c['ours_only']}/{c['grype_only']}")
    return {"ours": no, "grype": ng, "both": c["both"], "ours_only": c["ours_only"] - sup, "suppressed": sup,
            "grype_only": c["grype_only"], "dup_rows": (len(o) - no) + (len(g) - ng),
            "causes": {k: v for k, v in c["causes"].items() if k != "ours-only:grype-suppressed"},
            "fix_pairs": c["fix_state_pairs_on_agreement"], "linux_ours": ol, "linux_grype": gl,
            "temp": len(ours.get("temp", [])), "undetermined": len(ours.get("undetermined", [])),
            "not_assessed": len(ours.get("not_assessed", [])), "kernel_headers": ours.get("kernel_headers", 0),
            "unexplained": [r for r in c["disagreements"] if r["cause"] == "unexplained"]}


DISCLOSURES = [
    "1. The matching rules were fixed after comparing every Debian 12 record of the same frozen Grype DB with the "
    "tracker snapshot; the five images only select package/version combinations from that inspected record set. "
    "Q2 is a locked descriptive agreement study on images not used in development, not an independent validation "
    "of the rules, and not an accuracy figure. Grype is not ground truth.",
    "2. The first 300 sampled Q1 pairs were compared in a pre-freeze dry run (all agreed).",
    "3. The 1,225 edge pairs were written and used during development (reported apart). The 3,000-pair "
    "`dpkg_random.txt` check (seeded generator, not tracker versions) runs in the unit tests and passed; it did "
    "not lead to any change of the dpkg code.",
    "4. Image set amended from the plan before any measurement pull: `debian:12-slim` (same tag as the development "
    "image) and `python:3.12-slim-bookworm` (used in a development cross-check) were replaced by "
    "`ruby:3.3-slim-bookworm` and `php:8.3-cli-bookworm`. No other candidate was resolved or inspected.",
    "5. Dry runs of the Q2 mechanics used only the development image `debian@sha256:e67eeead…`.",
    "6. TEMP ids and the `linux` source were set apart after their size was known; the sensitivity table includes them.",
    "Scope: no claim beyond Debian 12, these five images and this tracker / Grype DB snapshot pair.",
]


# ------------------------------------------------------------------ score

def _last_attempt():
    ev = _attempts()
    err = ledger_ok(ev)
    if err:
        sys.exit("refusing: attempts.jsonl " + err)
    ends = [a for a in ev if a.get("event") == "end"]
    if not ends:
        sys.exit("no finished attempt")
    e = ends[-1]
    A = RUN_ROOT / f"attempt-{e['attempt']}"
    if e["raw_manifest_sha256"] is None and e["exit"] != 0:
        return e["attempt"], A, e, {}
    if sha(A / "raw_manifest.json") != e["raw_manifest_sha256"]:
        sys.exit("refusing: raw_manifest.json differs from attempts.jsonl")
    man = load(A / "raw_manifest.json")
    on_disk = {str(p.relative_to(A)) for p in A.rglob("*") if p.is_file() and p.name != "raw_manifest.json"}
    if on_disk != set(man):
        sys.exit(f"refusing: files not in raw_manifest.json: {sorted(on_disk - set(man))[:5]}")
    for f, h in man.items():
        if sha(A / f) != h:
            sys.exit(f"refusing: {f} differs from raw_manifest.json")
    return e["attempt"], A, e, man


def _r(n, d):
    return f"{n}/{d}" + (f" = {n / d:.4f}" if d else "")


def score():
    n, A, e, man = _last_attempt()

    def rd(rel):
        if rel not in man:
            sys.exit(f"refusing: {rel} is not in raw_manifest.json")
        return A / rel
    L = ["# Results: Debian matcher", "",
         "Pre-registered in PREREG_debmatch.md; inputs frozen in FREEZE_debmatch.json. Disclosures (fixed before the run):",
         "", *DISCLOSURES, "", f"Attempts: {json.dumps(_attempts())}", ""]
    if e["exit"] != 0:
        L.append(f"**Attempt {n} failed (exit {e['exit']}).** See attempt-{n}/run.log. Nothing below is scored.")
        (HERE / "RESULTS_debmatch.md").write_text("\n".join(L) + "\n")
        return
    check_freeze()                     # a successful attempt is scored only against unchanged frozen inputs
    # Q1
    split = load(rd("q1/split.json"))
    orc = [l.split() for l in rd("q1/oracle.txt").read_text().splitlines()]
    ours = [l.split() for l in rd("q1/ours.txt").read_text().splitlines()]
    pairs = [l.split() for l in rd("q1/pairs.txt").read_text().splitlines()]
    if not (len(orc) == len(ours) == len(pairs) == split["sampled"] + split["edge"]) or any(
            o[:2] != p or u[:2] != p for o, u, p in zip(orc, ours, pairs)):
        sys.exit("refusing: q1 files do not line up")
    t = q1_table([(p[0], p[1], o[2], u[2]) for p, o, u in zip(pairs, orc, ours)], split["sampled"])
    L += ["## Q1. dpkg version ordering (truth: `dpkg --compare-versions`, "
          f"dpkg {rd('q1/dpkg_version.txt').read_text().strip()} in {ORACLE_IMAGE[:19]}…)", "",
          f"- Sampled pairs (tracker versions; the first {PEEKED} were compared in a dry run): agree "
          f"{_r(t['sampled']['agree'], t['sampled']['n'])}; "
          f"dpkg relations {t['sampled']['oracle']}",
          f"- The same without the first {PEEKED} pairs (compared in a pre-freeze dry run): agree "
          f"{_r(t['unpeeked']['agree'], t['unpeeked']['n'])}",
          f"- Edge pairs (`dpkg_edge.txt`, written and used during development; reported apart): agree "
          f"{_r(t['edge']['agree'], t['edge']['n'])}", "",
          "| stratum (tags of the two versions) | pairs | agree |", "|---|---|---|"]
    L += [f"| {k} | {v['n']} | {v['agree']} |" for k, v in t["strata"].items()]
    L += ["", "Every disagreement (a, b, dpkg, ours):", ""]
    L += [f"- `{r[0]}` `{r[1]}` dpkg {r[2]} ours {r[3]}" for r in t["sampled"]["disagreements"] + t["edge"]["disagreements"]] or ["- none"]
    # Q2
    db = load(rd("ourdb.json"))
    recs = {}
    for l in rd("grype_records.jsonl").read_text().splitlines():
        r = json.loads(l)
        recs[(r["pkg"], r["id"])] = r
    COLS = ["ours", "grype", "both", "ours_only", "grype_only", "suppressed", "dup_rows", "linux_ours", "linux_grype",
            "temp", "undetermined", "not_assessed", "kernel_headers"]
    docs = [(ref, load(rd(f"q2/img{i}/ours.json")), load(rd(f"q2/img{i}/grype.json")),
             load(rd(f"q2/img{i}/image.json"))["digest"]) for i, ref in enumerate(IMAGES)]
    for inclusive in (False, True):
        title = ("## Q2. Agreement with Grype (registered table; unit: image, binary package, version, id; "
                 "namespace debian:distro:debian:12)") if not inclusive else \
                "## Q2 sensitivity: TEMP ids and the linux source included"
        cols = COLS if not inclusive else ["ours", "grype", "both", "ours_only", "grype_only", "suppressed"]
        L += ["", title, "", "| image | " + " | ".join(cols) + " |", "|---" * (len(cols) + 1) + "|"]
        tot: Counter = Counter()
        causes: Counter = Counter()
        fix: Counter = Counter()
        unexpl = []
        for ref, o, g, dig in docs:
            q = q2_image(o, g, recs, db, inclusive)
            L.append(f"| {ref} (`{dig.split('@')[-1][:19]}…`) | " + " | ".join(str(q[k]) for k in cols) + " |")
            tot.update({k: q[k] for k in cols})
            causes.update(q["causes"])
            fix.update(q["fix_pairs"])
            unexpl += [{"image": ref, **r} for r in q["unexplained"]]
        L.append("| **total** | " + " | ".join(str(tot[k]) for k in cols) + " |")
        L += ["", "Disagreement causes (first rule that applies, PREREG §Q2):", "", "| side:cause | count |", "|---|---|"]
        L += [f"| {k} | {v} |" for k, v in sorted(causes.items())] or ["| none | 0 |"]
        if inclusive:
            continue
        L += ["", "Fix state on agreed matches (ours | Grype):", "", "| pair | count |", "|---|---|"]
        L += [f"| {k} | {v} |" for k, v in sorted(fix.items())]
        L += ["", "Unexplained rows (each needs a written judgement from the tracker entry and the Grype record; "
              "judgements are added below this list in a separate, dated section, not edited into it):", ""]
        L += [f"- {r['image']}: {r['side']} {r['package']} {r['version']} {r['id']}" for r in unexpl] or ["- none"]
    (HERE / "RESULTS_debmatch.md").write_text("\n".join(L) + "\n")
    print("\n".join(L[:12]))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    {"freeze": freeze, "run": run, "score": score}.get(cmd, lambda: sys.exit(__doc__))()
