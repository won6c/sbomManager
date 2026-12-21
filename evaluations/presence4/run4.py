"""presence4 frozen measurement package: freeze, check, run test3 once, score.

    python evaluations/presence4/run4.py freeze --work W --keyring K
    python evaluations/presence4/run4.py check  --work W --keyring K
    python evaluations/presence4/run4.py run    --work W --keyring K
    python evaluations/presence4/run4.py score  --work W --keyring K

`run` refuses to start unless every recorded hash matches FREEZE_presence4.json, runs v2, v3 and
v3-selfnames on test3 through harness4, then checks the freeze again.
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
sys.path[:0] = [str(HERE), str(ROOT / "evaluations" / "presence3"), str(ROOT / "evaluations" / "presence2"),
                str(ROOT / "src")]

import harness as H                                          # noqa: E402  (presence2, unchanged)
import harness3 as H3                                        # noqa: E402  (presence3, unchanged)
import harness4 as H4                                        # noqa: E402

FREEZE = HERE / "FREEZE_presence4.json"
PACKAGE_FILES = ["evaluations/presence4/PREREG_presence4.md", "evaluations/presence4/run4.py",
                 "evaluations/presence4/STAGE1_FREEZE.json", "evaluations/presence4/DEV3.md",
                 "evaluations/presence3/harness3.py", "evaluations/presence2/harness.py",
                 "src/binsbom/openworld/propose2.py", "src/binsbom/openworld/selfname.py",
                 "src/binsbom/openworld/corroborate.py", "src/binsbom/openworld/engine.py",
                 "src/binsbom/openworld/lexer.py", "src/binsbom/openworld/strings.py",
                 "src/binsbom/openworld/debian.py", "src/binsbom/openworld/elfread.py",
                 "src/binsbom/openworld/stream.py", "src/binsbom/openworld/fetch.py",
                 "src/binsbom/openworld/spec.py", "src/binsbom/openworld/propose.py"]
WORK_FILES = ["background/packages.tsv", "background/df.bin", "background/generic_words.tsv",
              "sample/manifest.json", "sample/truth_dev.json", "sample/truth_test.json", "sample/paths.json",
              "sample/status.jsonl", "dev_selected.json", "dev_grid.json"]
STAGE_KEYS = ("stage1.json", *H4.cfg()["code_files"])


def _pip_freeze() -> str:
    return subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True).stdout


def record(work: Path, keyring: Path) -> dict:
    ids = json.loads((work / "sample" / "manifest.json").read_text())
    return {
        "stage1_presence4": H4.stage1_record(),
        "package_files": {f: H.sha256_file(ROOT / f) for f in PACKAGE_FILES},
        "work_files": {f: H.sha256_file(work / f) for f in WORK_FILES},
        "test_samples_sha256": hashlib.sha256("".join(
            H.sha256_file(work / "sample" / "samples" / f"{i}.elf") for i in ids["test"]).encode()).hexdigest(),
        "selected": json.loads((work / "dev_selected.json").read_text()),
        "n_test": len(ids["test"]),
        "inrelease_sha256": H.sha256_file(next((work / "cache").glob("InRelease.*"))),
        "keyring_sha256": H.sha256_file(keyring),
        "python_env_sha256": hashlib.sha256(_pip_freeze().encode()).hexdigest(),
    }


def check(work: Path, keyring: Path) -> dict:
    fz = json.loads(FREEZE.read_text())
    now = record(work, keyring)
    bad = [k for k in fz if k not in ("frozen_at", "git") and fz[k] != now.get(k)]
    s1 = json.loads((HERE / "STAGE1_FREEZE.json").read_text())
    if {k: s1[k] for k in STAGE_KEYS} != now["stage1_presence4"]:
        bad.append("presence4 stage1 vs its STAGE1_FREEZE.json")
    if bad:
        raise SystemExit(f"freeze check failed: {bad}")
    return fz


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["freeze", "check", "run", "score"])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--keyring", type=Path, required=True)
    a = ap.parse_args(argv)
    H4.log(a.work, sys.argv)
    if a.command == "freeze":
        rec = record(a.work, a.keyring)
        rec["git"] = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                                    text=True).stdout.strip()
        FREEZE.write_text(json.dumps(rec, indent=1) + "\n")
        print(f"wrote {FREEZE}")
        return 0
    check(a.work, a.keyring)
    print("freeze check passed")
    if a.command == "run":
        H4.main(["run", "--work", str(a.work), "--keyring", str(a.keyring), "--freeze", str(FREEZE)])
        check(a.work, a.keyring)
        print("freeze check passed after the run")
    elif a.command == "score":
        H4.main(["score", "--work", str(a.work), "--keyring", str(a.keyring)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
