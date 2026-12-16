"""Measurements v1.5 (PREREG_v15.md): freeze, run and score.

  python run_v15.py freeze          write FREEZE_v15.json (before any attempt)
  python run_v15.py run             one attempt: M1 then M2, into RUN_ROOT/attempt-<n>/
  python run_v15.py score           RESULTS_v15.md from the last allowed attempt

Scoring functions are pure and unit-tested in test_run_v15.py on synthetic data.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "evaluations/devsecops"))
sys.path.insert(0, str(REPO / "evaluations/binsbom/external"))

RUN_ROOT = Path(os.path.expanduser("~/work/devsecops_v15_run"))
CORPUS = Path(os.path.expanduser("~/work/external_out"))
PRESENCE_DB = Path(os.path.expanduser("~/work/corpus_out/db_presence.json"))
GRYPE_VOLUME = "grype-db-measure"
IMAGE = "devsecops-v15-m1:measure"
CASES_DIR = "/usr/local/bin/"
FROZEN_GLOBS = ["evaluations/devsecops_v15/PREREG_v15.md", "evaluations/devsecops_v15/run_v15.py",
                "evaluations/devsecops_v15/test_run_v15.py", "evaluations/devsecops_v15/m1/**/*",
                "src/devsecops/**/*", "src/binsbom/**/*", "scripts/buildinfo_wrap.sh", "ci/tools.lock.json",
                "evaluations/binsbom/external/score_pilot.py", "evaluations/binsbom/corpus/libs/*/lib.sh",
                "evaluations/devsecops/measure.py", "ci/gate-ignores.json"]
REFERENCED = ["evaluations/devsecops/manifest_a.json", "evaluations/devsecops/name_map.json",
              "evaluations/binsbom/external/truth.jsonl", "evaluations/binsbom/external/scan.jsonl"]


def load(p):
    return json.loads(Path(p).read_text())


def sha(p) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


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
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{GRYPE_VOLUME}:/db",
                        "-e", "GRYPE_DB_CACHE_DIR=/db", "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false",
                        _img("grype"), "db", "status", "-o", "json"], capture_output=True, text=True)
    d = json.loads(r.stdout or "{}")
    q = up.parse_qs(up.urlparse(d.get("from", "")).query)
    return {"built": d.get("built"), "schemaVersion": d.get("schemaVersion"),
            "archive_checksum": q.get("checksum", [None])[0]}


def baseline_categories() -> dict:
    """cve-bin-tool category per target row, by measurement A's own score_a (tables 4-5)."""
    import measure as MA
    m = load(REPO / "evaluations/devsecops/manifest_a.json")
    tr = {json.loads(l)["path"]: json.loads(l) for l in open(REPO / "evaluations/binsbom/external/truth.jsonl")}
    truth = {r["path"]: tr[r["path"][:-len(".stripped")] + ".plain"].get("version") for r in m["rows"]}
    pilot = {}
    for l in open(REPO / "evaluations/binsbom/external/scan.jsonl"):
        s = json.loads(l)
        if s["variant"] == "stripped":
            pilot[s["path"][:-len(".plain")] + ".stripped"] = s
    out = {}
    for r in m["rows"]:
        if not r["target_row"]:
            continue
        got = {lib: {MA.norm_version(v) for v in x.get("versions", [])}
               for lib, x in pilot.get(r["path"], {}).get("baseline", {}).items()}
        (out[r["path"]],) = list(MA.score_a([r], {"cbt": {r["path"]: got}}, truth, m["db_library_names"])["cbt"]["version"])
    return out


def freeze_snapshot() -> dict:
    return {"files": {str(p.relative_to(REPO)): sha(p) for p in frozen_files()},
            "referenced": {f: sha(REPO / f) for f in REFERENCED},
            "presence_db": sha(PRESENCE_DB), "python": pip_freeze(),
            "tool_pins": {k: v.get("image") for k, v in load(REPO / "ci/tools.lock.json").items() if isinstance(v, dict)},
            "baseline_mapping_sha256": hashlib.sha256(json.dumps(baseline_categories(), sort_keys=True).encode()).hexdigest(),
            "grype_db": grype_db_status(), "run_root": str(RUN_ROOT)}


def freeze():
    f = HERE / "FREEZE_v15.json"
    if f.exists():
        sys.exit("refusing: FREEZE_v15.json exists")
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--", *FROZEN_GLOBS, *REFERENCED],
                           capture_output=True, text=True).stdout.strip()
    if dirty:
        sys.exit("refusing: frozen files are not committed:\n" + dirty)
    snap = freeze_snapshot()
    snap["frozen_at_commit"] = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                                              capture_output=True, text=True).stdout.strip()
    want = load(REPO / "evaluations/devsecops/FREEZE.json")["grype_db"]
    if snap["grype_db"] != {k: want[k] for k in ("built", "schemaVersion", "archive_checksum")}:
        sys.exit(f"refusing: Grype DB in {GRYPE_VOLUME} is {snap['grype_db']}, measurement A used {want}")
    f.write_text(json.dumps(snap, indent=2) + "\n")
    print("frozen", len(snap["files"]), "files at", snap["frozen_at_commit"])


def check_freeze():
    fz = load(HERE / "FREEZE_v15.json")
    now = freeze_snapshot()
    bad = [k for k in ("files", "referenced", "presence_db", "python", "tool_pins", "baseline_mapping_sha256",
                       "grype_db", "run_root") if fz[k] != now[k]]
    if bad:
        sys.exit(f"refusing: differs from FREEZE_v15.json: {bad}")
    return fz


# ------------------------------------------------------------------ attempts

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


def next_attempt() -> tuple[int, Path]:
    """Attempt n+1 is allowed only for the first attempt, or after a Docker daemon error (exit 125) once."""
    ends = [a for a in _attempts() if a.get("event") == "end"]
    starts = [a for a in _attempts() if a.get("event") == "start"]
    if len(starts) > len(ends):
        sys.exit("refusing: an attempt started and never ended; report it, do not start another")
    if ends:
        if len(ends) >= 2 or ends[-1].get("exit") != 125:
            sys.exit("refusing: the measurement already has its attempt(s): " + json.dumps(ends))
    n = len(starts) + 1
    d = RUN_ROOT / f"attempt-{n}"
    if d.exists():
        sys.exit(f"refusing: {d} exists")
    return n, d


def raw_manifest(d: Path) -> dict:
    return {str(p.relative_to(d)): sha(p) for p in sorted(d.rglob("*")) if p.is_file() and p.name != "raw_manifest.json"}


# ------------------------------------------------------------------ helpers

def _img(tool):
    return load(REPO / "ci/tools.lock.json")[tool]["image"]


class DockerDaemonError(RuntimeError):
    pass


def _run(cmd: list[str], log, ok=(0,), **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    print(json.dumps({"cmd": cmd[:6], "rc": r.returncode, "stderr": (r.stderr or "")[-2000:]}), file=log, flush=True)
    if cmd[0] == "docker" and r.returncode == 125:
        raise DockerDaemonError(" ".join(cmd[:4]))
    if r.returncode not in ok:
        raise RuntimeError(f"{' '.join(cmd[:4])} exited {r.returncode}")
    return r


def _py(mod: str, *args, log, ok=(0,)):
    return _run([sys.executable, "-m", mod, *map(str, args)], log, ok=ok, env={**os.environ, "PYTHONPATH": str(REPO / "src")})


def truncate_map(bundle_root: Path, case: str):
    """broken-map: cut the map 40 bytes after the memory-map header (PREREG M1 step 1)."""
    (d,) = [p for p in (bundle_root / case).iterdir() if p.is_dir()]
    m = (d / "link.map").read_bytes()
    i = m.index(b"Linker script and memory map")
    (d / "link.map").write_bytes(m[: i + len("Linker script and memory map") + 40])


def _grype(sbom: Path, out: Path, log):
    _run(["docker", "run", "--rm", "--network", "none", "-v", f"{GRYPE_VOLUME}:/db", "-e", "GRYPE_DB_CACHE_DIR=/db",
          "-e", "GRYPE_DB_AUTO_UPDATE=false", "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false",
          "-v", f"{sbom.parent}:/in:ro", "-v", f"{out.parent}:/out", _img("grype"),
          f"sbom:/in/{sbom.name}", "-o", "json", "--file", f"/out/{out.name}"], log)


# ------------------------------------------------------------------ M1 run

def run_m1(A: Path, log):
    M = A / "m1"
    M.mkdir()
    exp = load(HERE / "m1/expected.json")
    ctx = ["--build-context", f"buildinfo-wrap={REPO / 'scripts'}"]
    _run(["docker", "build", "-q", *ctx, "-t", IMAGE, str(HERE / "m1")], log)
    _run(["docker", "build", "-q", *ctx, "--target", "buildinfo", "--output",
          f"type=local,dest={M / 'buildinfo'}", str(HERE / "m1")], log)
    truncate_map(M / "buildinfo", "broken-map")
    U = f"{os.getuid()}:{os.getgid()}"
    _run(["docker", "save", IMAGE, "-o", str(M / "image.tar")], log)
    _run(["docker", "run", "--rm", "--network", "none", "--user", U, "--tmpfs", "/tmp:rw,exec,mode=1777",
          "-e", "HOME=/tmp", "-e", "SYFT_CHECK_FOR_APP_UPDATE=false", "-v", f"{M}:/out", _img("syft"),
          "docker-archive:/out/image.tar", "-o", "cyclonedx-json=/out/syft.cdx.json"], log)
    cid = _run(["docker", "create", IMAGE, "/nonexistent"], log).stdout.strip()
    try:
        _run(["docker", "export", cid, "-o", str(M / "rootfs.tar")], log)
    finally:
        subprocess.run(["docker", "rm", cid], capture_output=True)
    # unique output hashes (attach() joins by sha256): checked before anything is scored
    with tarfile.open(M / "rootfs.tar") as t:
        hashes = {}
        for case in exp["cases"]:
            m = t.getmember(CASES_DIR.lstrip("/") + case)
            fobj = t.extractfile(m)
            if fobj is None:
                raise RuntimeError(f"{case} is not a regular file in the image")
            hashes[case] = hashlib.sha256(fobj.read()).hexdigest()
    (M / "output_sha256.json").write_text(json.dumps(hashes, indent=2))
    if len(set(hashes.values())) != len(hashes):
        raise RuntimeError("output sha256 collision between cases")
    _py("devsecops.presence", f"tar:{M / 'rootfs.tar'}", "--db", PRESENCE_DB, "-o", M / "presence.json", log=log)
    expect = [a for c in exp["cases"] for a in ("--expect", CASES_DIR + c)]
    _py("devsecops.buildinfo", M / "buildinfo", f"tar:{M / 'rootfs.tar'}", *expect, "-o", M / "buildinfo.json", log=log)
    for name, extra in (("with", ["--build", M / "buildinfo.json"]), ("without", [])):
        _py("devsecops.merge", M / "syft.cdx.json", M / "presence.json", *extra, "--out", M / f"{name}.cdx.json",
            "--grype-out", M / f"{name}.grype.cdx.json", log=log)
        _grype(M / f"{name}.grype.cdx.json", M / f"{name}.grype.json", log)
        # exit 1 is a failing verdict, a valid result; both gates always run
        _py("devsecops.gate", M / f"{name}.grype.json", "--ignores", REPO / "ci/gate-ignores.json",
            "--sbom", M / f"{name}.cdx.json", "--out", M / f"{name}.gate.json", log=log, ok=(0, 1))
        if not (M / f"{name}.gate.json").is_file():
            raise RuntimeError(f"gate ({name}) wrote no result")
    (M / "image.tar").unlink()
    (M / "rootfs.tar").unlink()


# ------------------------------------------------------------------ M2 run

def run_m2(A: Path, log):
    m = load(REPO / "evaluations/devsecops/manifest_a.json")
    M = A / "m2"
    M.mkdir()
    for r in m["rows"]:
        if sha(CORPUS / r["path"]) != r["sha256"]:
            raise RuntimeError(f"{r['path']} does not match manifest_a.json")
    for r in m["rows"]:
        d = M / r["path"].replace("/", "__")
        inp = d / "in"
        inp.mkdir(parents=True)
        caller = Path(r["path"]).name.rsplit(".", 1)[0]
        shutil.copy2(CORPUS / r["path"], inp / caller)
        _py("devsecops.presence", inp, "--db", PRESENCE_DB, "-o", d / "presence.json", log=log)
        shutil.copy2(inp / caller, d / "scanned.bin")      # kept: the scorer re-reads evidence runs from it
        shutil.rmtree(inp)


def run():
    fz = check_freeze()
    n, A = next_attempt()
    _log_attempt({"event": "start", "attempt": n, "time": time.time(), "commit": fz["frozen_at_commit"],
                  "freeze_sha256": sha(HERE / "FREEZE_v15.json"), "argv": sys.argv})
    A.mkdir(parents=True)
    rc = 0
    with open(A / "run.log", "w") as log:
        try:
            run_m1(A, log)
            run_m2(A, log)
        except DockerDaemonError as e:
            rc = 125
            print("docker daemon error:", e, file=log)
        except Exception as e:  # any other failure ends the measurement as failed
            rc = 1
            print("failed:", repr(e), file=log)
    man = raw_manifest(A)
    (A / "raw_manifest.json").write_text(json.dumps(man, indent=2))
    _log_attempt({"event": "end", "attempt": n, "time": time.time(), "exit": rc,
                  "raw_manifest_sha256": sha(A / "raw_manifest.json")})
    print("attempt", n, "exit", rc)
    return rc


# ------------------------------------------------------------------ scoring (pure)

def m1_observed(buildinfo: dict, sbom_with: dict, case: str) -> dict:
    path = CASES_DIR + case
    recs = [r for r in buildinfo["records"] if r.get("output_path", "").rsplit("/", 1)[-1] == case]
    obs: dict = {"attach_state": None, "status": None, "parse_status": None, "inputs": None, "reason": None}
    if recs:
        r = recs[0]
        obs = {"attach_state": r["attach_state"], "status": r["status"], "parse_status": r.get("parse_status"),
               "reason": r.get("reason"),
               "inputs": sorted([i["archive_path"].rsplit("/", 1)[-1], i["status"], i["owner"]["status"]]
                                for i in r.get("inputs", []))}
        obs["n_records"] = len(recs)
    comps = []
    for c in sbom_with.get("components", []):
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        locs = [o.get("location") for o in c.get("evidence", {}).get("occurrences", [])]
        if props.get("devsecops:origin") == "build-record" and path in locs:
            comps.append(c.get("purl"))
    obs["components"] = sorted(comps)
    return obs


def m1_compare(exp_case: dict, obs: dict) -> list[str]:
    """Names of fields that differ (empty = case matches)."""
    bad = []
    for k in ("attach_state", "status", "parse_status"):
        if exp_case.get(k) != obs.get(k):
            bad.append(k)
    ei = exp_case.get("inputs")
    if (sorted(ei) if ei is not None else None) != obs.get("inputs"):
        bad.append("inputs")
    if sorted(exp_case["components"]) != obs["components"]:
        bad.append("components")
    if "reason_prefix" in exp_case and not (obs.get("reason") or "").startswith(exp_case["reason_prefix"]):
        bad.append("reason")
    if obs.get("n_records", 1) != 1:
        bad.append("n_records")
    return bad


def gate_blocking(g: dict) -> set:
    return {(b["id"], b["package"], b["version"]) for b in g["block"]}


def m1_invariance(g_with: dict, g_without: dict, grype_with: dict, sbom_with: dict) -> dict:
    build_refs = set()
    build_purls = set()
    for c in sbom_with.get("components", []):
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        if props.get("devsecops:origin") == "build-record":
            build_refs.add(c.get("bom-ref"))
            build_purls.add(c.get("purl"))
    # Grype echoes the input PURL; build-record PURLs (arch=source) cannot equal a Syft binary-package PURL
    build_matches = [(m["vulnerability"]["id"], m["artifact"]["name"], m["artifact"]["version"])
                     for m in grype_with.get("matches", []) if m["artifact"].get("purl") in build_purls]
    warned = {(w["id"], w["package"], w["version"]) for w in g_with["warn"]}
    in_warn = sum(k in warned for k in build_matches)
    return {"pass_with": g_with["pass"], "pass_without": g_without["pass"],
            "block_with": sorted(gate_blocking(g_with)), "block_without": sorted(gate_blocking(g_without)),
            "identical": g_with["pass"] == g_without["pass"] and gate_blocking(g_with) == gate_blocking(g_without),
            "build_record_matches": len(build_matches), "build_record_matches_in_warn": in_warn,
            "all_build_record_matches_warn": in_warn == len(build_matches)}


def hint_of(presence: dict, library: str) -> dict | None:
    for c in presence.get("components", []):
        if c.get("name") == library:
            props = {p["name"]: p["value"] for p in c.get("properties", [])}
            return {"status": props.get("devsecops:version_hint_status"), "version": props.get("devsecops:version_hint"),
                    "evidence": json.loads(props["devsecops:version_hint_evidence"])
                    if "devsecops:version_hint_evidence" in props else None,
                    "conflicts": props.get("devsecops:version_hint_conflicts")}
    return None


def category(h: dict | None, truth: str | None, norm) -> str:
    if h is None:
        return "presence miss"
    if h["status"] == "conflicting hints":
        return "conflicting"
    if h["status"] != "hint":
        return "no hint"
    return "exact" if norm(h["version"]) == norm(truth) else "wrong"


RUN_RE = re.compile(rb"[\x20-\x7e]{6,512}")


def run_at(data: bytes, offset: int) -> bytes | None:
    m = RUN_RE.match(data, offset)
    return m.group() if m else None


def misattributed(data: bytes, ev: dict, library: str, patterns: dict) -> bool | None:
    """True if the evidence run also matches another library's pattern; None if the run cannot be verified."""
    run = run_at(data, ev["offset"])
    if run is None or hashlib.sha256(run).hexdigest() != ev["run_sha256"]:
        return None
    s = run.decode("ascii")
    return any(p.match(s) for lib, ps in patterns.items() if lib != library for p in ps)


def m2_tables(rows: list[dict], truth: dict, presence: dict, outside: set, baseline_cat: dict, norm,
              misattr: dict, libs: list[str]) -> dict:
    """rows: manifest_a rows; truth[path] = upstream version of the target; presence[path] = presence.json or None
    (failed); outside = target-row paths whose truth version is outside the DB; baseline_cat[path] = measurement A
    category for cve-bin-tool; misattr[(path, lib)] = True/False/None for single-version hints."""
    T: dict = {}
    bins_with_hint = 0
    findings = Counter()
    false_hints = hint_findings = 0
    mis = Counter()
    evidence_errors = []
    decisions = Counter()
    controls = {r["path"]: [] for r in rows if not r["target_row"]}
    for r in rows:
        p = presence.get(r["path"])
        found = {c["name"] for c in (p or {}).get("components", [])}
        hinted = False
        for lib in libs:
            h = hint_of(p, lib) if p and lib in found else None
            if h is None:
                continue
            findings[h["status"]] += 1
            if h["status"] in ("hint", "conflicting hints"):
                hinted = True
                hint_findings += 1
                in_map = lib in r["libraries_in_map"]
                if not in_map:
                    false_hints += 1
                kind = ("target" if r["target_row"] and lib == r["library"] else
                        "in map, version unknown" if in_map else "not in map (false)")
                decisions[kind] += 1
                if not r["target_row"]:
                    controls[r["path"]].append({"library": lib, "status": h["status"],
                                                "version": h.get("version") or h.get("conflicts"), "in_map": in_map})
            if h["status"] == "hint":
                v = misattr.get((r["path"], lib))
                if v is None:
                    evidence_errors.append([r["path"], lib])     # reported as an error, not counted
                else:
                    mis["misattributed" if v else "not misattributed"] += 1
        bins_with_hint += hinted
    T["t1"] = {"binaries_with_hint": (bins_with_hint, len(rows)), "findings_by_status": dict(findings),
               "presence_findings": sum(findings.values()), "false_hints": (false_hints, hint_findings),
               "misattribution": dict(mis), "single_hints": sum(mis.values()), "evidence_errors": evidence_errors}
    cats = ("exact", "wrong", "conflicting", "no hint", "presence miss")
    targets = [r for r in rows if r["target_row"]]
    cat = {r["path"]: category(hint_of(presence.get(r["path"]), r["library"]) if presence.get(r["path"]) else None,
                               truth[r["path"]], norm) for r in targets}
    failed = [r["path"] for r in targets if presence.get(r["path"]) is None]
    T["t2"] = {c: sum(cat[r["path"]] == c for r in targets) for c in cats}
    T["t2_failed"] = failed
    det = [r for r in targets if cat[r["path"]] != "presence miss"]
    T["t3"] = {c: sum(cat[r["path"]] == c for r in det) for c in cats if c != "presence miss"}
    T["t3_n"] = len(det)
    out_rows = [r for r in targets if r["path"] in outside]
    T["t4"] = {"n": len(out_rows), "hint": {c: sum(cat[r["path"]] == c for r in out_rows) for c in cats},
               "baseline": dict(Counter(baseline_cat[r["path"]] for r in out_rows))}
    T["t5"] = {"n": len(targets), "hint": T["t2"], "baseline": dict(Counter(baseline_cat[r["path"]] for r in targets))}
    T["t6"] = {lib: {"target_rows": sum(r["library"] == lib for r in targets),
                     **{c: sum(r["library"] == lib and cat[r["path"]] == c for r in targets) for c in cats}}
               for lib in libs}
    T["t7"] = {"decisions": len(rows) * len(libs), **dict(decisions),
               "controls": {p: {"libraries_in_map": next(r["libraries_in_map"] for r in rows if r["path"] == p),
                                "hints": h} for p, h in controls.items()}}
    any_hint = [r for r in targets if cat[r["path"]] in ("exact", "wrong", "conflicting")]
    T["t8"] = (sum(cat[r["path"]] == "exact" for r in any_hint), len(any_hint))
    return T


def outside_db(rows: list[dict], truth: dict, dbv: dict) -> set:
    return {r["path"] for r in rows if r["target_row"] and truth[r["path"]] not in dbv.get(r["library"], ())}


# ------------------------------------------------------------------ score

def ledger_ok(events: list[dict]) -> str | None:
    """None if the attempt log follows the rules: start/end pairs in order, numbered 1.., a second attempt
    only after exit 125 of the first, at most two attempts."""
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


def _last_attempt() -> tuple[int, Path, dict, dict]:
    ev = _attempts()
    err = ledger_ok(ev)
    if err:
        sys.exit("refusing: attempts.jsonl " + err)
    ends = [a for a in ev if a.get("event") == "end"]
    if not ends:
        sys.exit("no finished attempt")
    e = ends[-1]
    A = RUN_ROOT / f"attempt-{e['attempt']}"
    if sha(A / "raw_manifest.json") != e["raw_manifest_sha256"]:
        sys.exit("refusing: raw_manifest.json differs from attempts.jsonl")
    man = load(A / "raw_manifest.json")
    on_disk = {str(p.relative_to(A)) for p in A.rglob("*") if p.is_file() and p.name != "raw_manifest.json"}
    if on_disk != set(man):
        sys.exit(f"refusing: files not in raw_manifest.json: {sorted(on_disk - set(man))[:5]}, "
                 f"missing: {sorted(set(man) - on_disk)[:5]}")
    for f, h in man.items():
        if sha(A / f) != h:
            sys.exit(f"refusing: {f} differs from raw_manifest.json")
    return e["attempt"], A, e, man


def _r(n, d):
    return f"{n}/{d}" + (f" = {n / d:.2f}" if d else "")


def score():
    check_freeze()
    n, A, e, man = _last_attempt()
    has = lambda f: f in man

    def rd(rel: str):
        if rel not in man:
            sys.exit(f"refusing: {rel} is not in raw_manifest.json")
        return load(A / rel)
    import measure as MA
    import score_pilot
    from devsecops.presence import _patterns
    L = ["# Results v1.5: build records and version hints", "",
         "M2 is post-hoc: the corpus, its truth and the cve-bin-tool baseline were known before the version "
         "patterns were written. Pre-registered in PREREG_v15.md; inputs frozen in FREEZE_v15.json.", "",
         f"Attempts: {json.dumps([a for a in _attempts()])}", ""]
    if e["exit"] != 0:
        L += [f"**Attempt {n} failed (exit {e['exit']}).** See attempt-{n}/run.log. Nothing below is scored."]
        (HERE / "RESULTS_v15.md").write_text("\n".join(L) + "\n")
        return
    # ---- M1
    exp = load(HERE / "m1/expected.json")
    M = A / "m1"
    bi, sw = rd("m1/buildinfo.json"), rd("m1/with.cdx.json")
    pres = rd("m1/presence.json")
    syft = rd("m1/syft.cdx.json")
    L += ["## M1. Build-record conformance (expected vs. observed; not an accuracy figure)", "",
          "| case | expected | observed | match | context: Syft lists zlib / presence zlib (hint) |", "|---|---|---|---|---|"]
    ok = 0
    for case, ec in exp["cases"].items():
        ob = m1_observed(bi, sw, case)
        bad = m1_compare(ec, ob)
        ok += not bad
        path = CASES_DIR + case
        syft_z = any(c.get("name", "").startswith("zlib") and path in json.dumps(c) for c in syft.get("components", []))
        pz = [c for c in pres.get("components", []) if c["name"] == "zlib"
              and c["evidence"]["occurrences"][0]["location"] == path]
        ph = hint_of({"components": pz}, "zlib") if pz else None
        ctx = f"{'yes' if syft_z else 'no'} / {('yes (' + str(ph['status']) + (' ' + ph['version'] if ph.get('version') else '') + ')') if ph else 'no'}"
        fmt = lambda d: json.dumps({k: d.get(k) for k in ("attach_state", "status", "parse_status", "inputs",
                                                          "components", "reason_prefix", "reason") if k in d})
        L.append(f"| {case} | `{fmt(ec)}` | `{fmt(ob)}` | {'yes' if not bad else 'no: ' + ', '.join(bad)} | {ctx} |")
    miss_ok = bi["build_record_missing"] == exp["build_record_missing"]
    hashes = rd("m1/output_sha256.json")
    inv = m1_invariance(rd("m1/with.gate.json"), rd("m1/without.gate.json"), rd("m1/with.grype.json"), sw)
    L += ["", f"Cases fully matching: {ok}/{len(exp['cases'])}. `build_record_missing` as expected: "
          f"{'yes' if miss_ok else 'no: ' + json.dumps(bi['build_record_missing'])}. "
          f"Distinct output hashes: {len(set(hashes.values()))}/{len(hashes)}.", "",
          f"Gate invariance: with build records pass={inv['pass_with']}, without pass={inv['pass_without']}; "
          f"blocking sets identical: {'yes' if inv['identical'] else 'no'} "
          f"({len(inv['block_with'])} / {len(inv['block_without'])} blocking). Grype matches on build-record "
          f"components: {inv['build_record_matches']}, in warn: {inv['build_record_matches_in_warn']} "
          f"(all in warn: {'yes' if inv['all_build_record_matches_warn'] else 'no'}).", "",
          f"Blocking with build records: `{json.dumps(inv['block_with'])}`", "",
          f"Blocking without build records: `{json.dumps(inv['block_without'])}`", ""]
    # ---- M2
    m = load(REPO / "evaluations/devsecops/manifest_a.json")
    nm = load(REPO / "evaluations/devsecops/name_map.json")
    libs = m["db_library_names"]
    tr = {json.loads(l)["path"]: json.loads(l) for l in open(REPO / "evaluations/binsbom/external/truth.jsonl")}
    truth = {r["path"]: tr[r["path"][:-len(".stripped")] + ".plain"].get("version") for r in m["rows"]}
    outside = outside_db(m["rows"], truth, score_pilot.db_versions())
    targets = [r for r in m["rows"] if r["target_row"]]
    if len(targets) != 108 or len(outside) != 73:
        sys.exit(f"stop: {len(targets)} target rows, {len(outside)} outside the DB (expected 108, 73)")
    base = baseline_categories()
    b_all = Counter(base.values())
    b_out = Counter(base[p] for p in outside)
    if (b_all["exact"], b_all["wrong"], b_all["not detected"]) != (50, 2, 56) or \
       (b_out["exact"], b_out["wrong"], b_out["not detected"]) != (30, 2, 41):
        sys.exit(f"stop: baseline not reproduced: {dict(b_all)} / {dict(b_out)}")
    presence, misattr = {}, {}
    pats = _patterns()
    for r in m["rows"]:
        d = f"m2/{r['path'].replace('/', '__')}"
        if not has(f"{d}/presence.json"):
            presence[r["path"]] = None
            continue
        presence[r["path"]] = rd(f"{d}/presence.json")
        if f"{d}/scanned.bin" not in man:
            sys.exit(f"refusing: {d}/scanned.bin is not in raw_manifest.json")
        data = (A / d / "scanned.bin").read_bytes()
        for lib in libs:
            h = hint_of(presence[r["path"]], lib)
            if h and h["status"] == "hint":
                misattr[(r["path"], lib)] = misattributed(data, h["evidence"], lib, pats)
    T = m2_tables(m["rows"], truth, presence, outside, base, MA.norm_version, misattr, libs)
    note = ("_An upstream version string is a hint about the source release. It does not show the distro revision, "
            "backports, or whether a vulnerable function is present; in measurement A, assuming the right upstream "
            "version, 43 of 46 backport-fixed pairs and 64 of 183 pairs without the vulnerable code still matched. "
            "Hints are not used for CVE matching._")
    cats = ("exact", "wrong", "conflicting", "no hint", "presence miss")
    t1 = T["t1"]
    L += ["## M2. Version hints on the measurement-A corpus (post-hoc, descriptive)", "", note, "",
          "### 1. 116 binaries", "",
          f"- binaries with a hint or conflicting hints: {_r(*t1['binaries_with_hint'])}",
          f"- presence findings by hint status: {t1['findings_by_status']} (of {t1['presence_findings']})",
          f"- false hints (library not in the linker map): {_r(*t1['false_hints'])}",
          f"- single-version hints by misattribution check: {t1['misattribution']} (of {t1['single_hints']}; "
          f"evidence that could not be re-read and verified, reported as errors and not counted: "
          f"{t1['evidence_errors'] or 'none'})", "",
          "### 2–3. 108 target rows", "", "| rows | " + " | ".join(cats) + " |", "|---" * (len(cats) + 1) + "|",
          f"| all 108 | " + " | ".join(str(T["t2"][c]) for c in cats) + " |",
          f"| presence detected ({T['t3_n']}) | " + " | ".join(str(T["t3"].get(c, "—")) for c in cats) + " |", ""]
    if T["t2_failed"]:
        L.append(f"Failed presence runs (counted as presence miss): {T['t2_failed']}")
    L += ["### 4–5. Hint vs. cve-bin-tool 3.4 checkers (pilot run, reused)", "",
          "| rows | hint: " + " / ".join(cats) + " | baseline: exact / wrong / not detected |", "|---|---|---|"]
    for label, t in (("outside the DB (73)", T["t4"]), ("all target rows (108)", T["t5"])):
        L.append(f"| {label} | " + " / ".join(str(t["hint"][c]) for c in cats) + " | "
                 + " / ".join(str(t["baseline"].get(c, 0)) for c in ("exact", "wrong", "not detected")) + " |")
    L += ["", note, "", "### 6. Per library", "", "| library | target rows | " + " | ".join(cats) + " |",
          "|---" * (len(cats) + 2) + "|"]
    for lib, x in T["t6"].items():
        L.append(f"| {lib} | {x['target_rows']} | " + " | ".join(str(x[c]) for c in cats) + " |")
    t7 = T["t7"]
    L += ["", f"### 7. All {t7['decisions']} library decisions", "",
          f"Hints (incl. conflicting) on the target library: {t7.get('target', 0)}; on a non-target library in the "
          f"map (not evaluable): {t7.get('in map, version unknown', 0)}; on a library not in the map (false): "
          f"{t7.get('not in map (false)', 0)}.", "", "| control binary | libraries in its map | hints |", "|---|---|---|"]
    for cb, x in t7["controls"].items():
        L.append(f"| {cb} | {', '.join(x['libraries_in_map']) or '—'} | {json.dumps(x['hints']) if x['hints'] else 'none'} |")
    L += ["",
          f"### 8. Target-component exactness: {_r(*T['t8'])} (exact over target rows with a hint or conflicting hints)", ""]
    (HERE / "RESULTS_v15.md").write_text("\n".join(L) + "\n")
    print("wrote RESULTS_v15.md")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "freeze":
        freeze()
    elif cmd == "run":
        raise SystemExit(run())
    elif cmd == "score":
        score()
    else:
        sys.exit(__doc__)
