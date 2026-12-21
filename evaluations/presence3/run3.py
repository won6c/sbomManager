"""presence3 frozen measurement package: freeze, check, run test2 once, score.

    python evaluations/presence3/run3.py freeze --work W --keyring K --db PRESENCE_DB
    python evaluations/presence3/run3.py check  --work W --keyring K --db PRESENCE_DB
    python evaluations/presence3/run3.py run    --work W --keyring K --db PRESENCE_DB
    python evaluations/presence3/run3.py score  --work W --keyring K --db PRESENCE_DB

`run` refuses to start unless every recorded hash matches FREEZE_presence3.json, runs v1 and v2
(and the path ablation) on test2 through harness3, the three context baselines through
presence2's unchanged baselines.py, then checks the freeze again.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path[:0] = [str(HERE), str(ROOT / "evaluations" / "presence2"), str(ROOT / "src")]

import baselines as B                                        # noqa: E402  (presence2, unchanged)
import harness as H                                          # noqa: E402  (presence2, unchanged)
import harness3 as H3                                        # noqa: E402

FREEZE = HERE / "FREEZE_presence3.json"
PACKAGE_FILES = ["evaluations/presence3/PREREG_presence3.md", "evaluations/presence3/run3.py",
                 "evaluations/presence3/STAGE1_FREEZE.json", "evaluations/presence3/AMENDMENT_1.json",
                 "evaluations/presence2/baselines.py", "evaluations/presence2/baseline_cbt/Dockerfile",
                 "evaluations/presence2/baseline_cbt/scan_cbt.py",
                 "evaluations/presence2/baseline_cbt/requirements.frozen.txt",
                 "evaluations/presence2/baseline_cbt/cbt_version_map.db",
                 "src/devsecops/presence.py", "src/binsbom/identify.py", "src/binsbom/db.py",
                 "src/binsbom/matcher.py", "src/binsbom/fingerprint.py", "src/binsbom/source.py"]
WORK_FILES = ["background/packages.tsv", "background/df.bin", "background/generic_words.tsv",
              "sample/manifest.json", "sample/truth_dev.json", "sample/truth_test.json", "sample/paths.json",
              "sample/status.jsonl", "dev_selected.json", "dev_grid.json"]
STAGE_KEYS = ("stage1.json", *H3.cfg()["code_files"])


def _pip_freeze() -> str:
    return subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True).stdout


def record(work: Path, keyring: Path, db: Path | None) -> dict:
    ids = json.loads((work / "sample" / "manifest.json").read_text())
    return {
        "stage1_presence2": H.stage1_record(),
        "stage1_presence3": H3.stage1_record(),
        "package_files": {f: H.sha256_file(ROOT / f) for f in PACKAGE_FILES},
        "work_files": {f: H.sha256_file(work / f) for f in WORK_FILES},
        "test_samples_sha256": hashlib.sha256("".join(
            H.sha256_file(B.sample_path(work, i)) for i in ids["test"]).encode()).hexdigest(),
        "selected": json.loads((work / "dev_selected.json").read_text()),
        "v1_params": H3.cfg()["v1_params"],
        "n_test": len(ids["test"]),
        "inrelease_sha256": H.sha256_file(next((work / "cache").glob("InRelease.*"))),
        "keyring_sha256": H.sha256_file(keyring),
        "python_env_sha256": hashlib.sha256(_pip_freeze().encode()).hexdigest(),
        "images": {"cve-bin-tool": B._image_id(B.CBT_IMAGE),
                   "syft": B.SYFT_IMAGE, "syft_local_id": B._image_id(B.SYFT_IMAGE)},
        "presence_db_sha256": H.sha256_file(db) if db else None,
    }


def check(work: Path, keyring: Path, db: Path | None) -> dict:
    if db is None:
        raise SystemExit("freeze check failed: --db required")
    fz = json.loads(FREEZE.read_text())
    now = record(work, keyring, db)
    bad = [k for k in fz if k not in ("frozen_at", "git") and fz[k] != now.get(k)]
    p2 = json.loads((ROOT / "evaluations" / "presence2" / "STAGE1_FREEZE.json").read_text())
    if now["stage1_presence2"] != p2:
        bad.append("presence2 stage1 vs its STAGE1_FREEZE.json")
    amend = json.loads((HERE / "AMENDMENT_1.json").read_text())
    if {k: amend[k] for k in STAGE_KEYS} != now["stage1_presence3"]:
        bad.append("presence3 stage1 vs AMENDMENT_1.json")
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
    H3.log(a.work, sys.argv)
    if a.command == "freeze":
        rec = record(a.work, a.keyring, a.db)
        rec["git"] = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                                    text=True).stdout.strip()
        FREEZE.write_text(json.dumps(rec, indent=1) + "\n")
        print(f"wrote {FREEZE}")
        return 0
    check(a.work, a.keyring, a.db)
    print("freeze check passed")
    if a.command == "run":
        H3.main(["run", "--work", str(a.work), "--keyring", str(a.keyring), "--freeze", str(FREEZE)])
        B.main(["cve-bin-tool", "--work", str(a.work)])
        B.main(["syft", "--work", str(a.work)])
        B.main(["presence", "--work", str(a.work), "--db", str(a.db)])
        check(a.work, a.keyring, a.db)
        print("freeze check passed after the run")
    elif a.command == "score":
        H3.main(["score", "--work", str(a.work), "--keyring", str(a.keyring)])
        B.main(["score", "--work", str(a.work), "--keyring", str(a.keyring)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
