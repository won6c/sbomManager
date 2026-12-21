"""presence2: FREEZE record, freeze check, and the one test run.

    python evaluations/presence2/run_frozen.py freeze --work DIR --keyring K --db PRESENCE_DB
    python evaluations/presence2/run_frozen.py run    --work DIR --keyring K --db PRESENCE_DB
    python evaluations/presence2/run_frozen.py score  --work DIR --keyring K

`freeze` writes FREEZE_presence2.json (committed before the run). `run` and `score` refuse to start
if any recorded hash differs. `run` = open-world test run (harness.py run, resumable) then the three
baselines; `score` = harness.py score (the only reader of truth_test.json) and baselines.py score.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "src"))

import baselines as B                                        # noqa: E402
import harness as H                                          # noqa: E402

FREEZE = HERE / "FREEZE_presence2.json"
PACKAGE_FILES = ["evaluations/presence2/PREREG_presence2.md", "evaluations/presence2/run_frozen.py",
                 "evaluations/presence2/baselines.py", "evaluations/presence2/baseline_cbt/Dockerfile",
                 "evaluations/presence2/baseline_cbt/scan_cbt.py",
                 "evaluations/presence2/baseline_cbt/requirements.frozen.txt",
                 "evaluations/presence2/baseline_cbt/cbt_version_map.db",
                 "evaluations/presence2/STAGE1_FREEZE.json",
                 "src/devsecops/presence.py", "src/binsbom/identify.py", "src/binsbom/db.py",
                 "src/binsbom/matcher.py", "src/binsbom/fingerprint.py", "src/binsbom/source.py"]
WORK_FILES = ["background/packages.tsv", "background/df.bin", "sample/manifest.json",
              "sample/truth_dev.json", "sample/truth_test.json", "sample/status.jsonl", "dev_selected.json",
              "dev_grid.json"]


def _pip_freeze() -> str:
    return subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True).stdout


def record(work: Path, keyring: Path, db: Path | None) -> dict:
    ids = json.loads((work / "sample" / "manifest.json").read_text())
    rec = {
        "stage1": H.stage1_record(),
        "package_files": {f: H.sha256_file(ROOT / f) for f in PACKAGE_FILES},
        "work_files": {f: H.sha256_file(work / f) for f in WORK_FILES},
        "test_samples_sha256": H.hashlib.sha256("".join(
            H.sha256_file(B.sample_path(work, i)) for i in ids["test"]).encode()).hexdigest(),
        "selected": json.loads((work / "dev_selected.json").read_text()),
        "n_test": len(ids["test"]),
        "inrelease_sha256": H.sha256_file(next((work / "cache").glob("InRelease.*"))),
        "keyring_sha256": H.sha256_file(keyring),
        "python_env_sha256": H.hashlib.sha256(_pip_freeze().encode()).hexdigest(),
        "images": {"cve-bin-tool": B._image_id(B.CBT_IMAGE),
                   "syft": B.SYFT_IMAGE, "syft_local_id": B._image_id(B.SYFT_IMAGE)},   # present locally
        "presence_db_sha256": H.sha256_file(db) if db else None,
    }
    return rec


def check(work: Path, keyring: Path, db: Path | None, need_db: bool = True) -> dict:
    fz = json.loads(FREEZE.read_text())
    now = record(work, keyring, db)
    stage1 = json.loads((HERE / "STAGE1_FREEZE.json").read_text())
    bad = [k for k in fz if k not in ("frozen_at", "git", "presence_db_sha256") and fz[k] != now.get(k)]
    if need_db and db is None:
        bad.append("presence_db_sha256 (--db required)")
    elif db is not None and now["presence_db_sha256"] != fz["presence_db_sha256"]:
        bad.append("presence_db_sha256")
    if now["stage1"] != stage1:
        bad.append("stage1 vs STAGE1_FREEZE.json")
    if bad:
        raise SystemExit(f"freeze check failed: {bad}")
    return fz


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["freeze", "check", "run", "score"])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--keyring", type=Path, required=True)
    ap.add_argument("--db", type=Path)
    a = ap.parse_args(argv)
    H.log_command(a.work, sys.argv)
    if a.command == "freeze":
        rec = record(a.work, a.keyring, a.db)
        rec["git"] = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                                    text=True).stdout.strip()
        FREEZE.write_text(json.dumps(rec, indent=1) + "\n")
        print(f"wrote {FREEZE}")
        return 0
    fz = check(a.work, a.keyring, a.db, need_db=a.command in ("run", "check"))
    print("freeze check passed")
    if a.command == "run":
        sel = a.work / "freeze_params.json"
        sel.write_text(json.dumps({k: fz["selected"][k] for k in ("D", "k", "theta")}))
        H.main(["run", "--work", str(a.work), "--keyring", str(a.keyring), "--freeze", str(sel)])
        B.main(["cve-bin-tool", "--work", str(a.work)])
        B.main(["syft", "--work", str(a.work)])
        B.main(["presence", "--work", str(a.work), "--db", str(a.db)])
        check(a.work, a.keyring, a.db)
        print("freeze check passed after the run")
    elif a.command == "score":
        H.main(["score", "--work", str(a.work), "--keyring", str(a.keyring)])
        B.main(["score", "--work", str(a.work), "--keyring", str(a.keyring)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
