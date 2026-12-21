"""presence2 context baselines (plan rev3 §3.3): cve-bin-tool 3.4, Syft, current presence (fingerprint DB).

No superiority claim: these tools answer a different question (known products / known libraries),
so they are scored leniently and reported as context.

    python evaluations/presence2/baselines.py <cve-bin-tool|syft|presence|score> --work DIR [--db FILE]

- every tool sees only the test items' <id>.elf files (hash names), never paths or package data;
- cve-bin-tool and Syft run in containers pinned by image id/digest, --pull=never, --network none;
- current presence runs in-process from this repo with the release DB (sha256 checked);
- scoring (lenient, "any of"): an item counts as correct when ANY name the tool reports maps,
  by the same rule-only map as the open-world proposals (debian.Sources.map_token), to the
  truth source package. "given" = the tool reported at least one name.
Bootstrap: same row bootstrap as harness.py, seed sha256(seed|'bootstrap-baseline|'+tool).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(HERE))

import harness as H                                          # noqa: E402

SYFT_IMAGE = "anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"
CBT_IMAGE = "presence2-cbt:local"
CBT_IMAGE_ID = "sha256:1d74dd8fa2513eca184dd4543036b31777326a4cdbec935fc78fbf0a508c92e1"
PRESENCE_DB_SHA256 = "8f6d3a4b6f89744368dcf3f03b3819f612baf269be7fc84435a7282e402ae63d"   # ci/presence-db.sha256
TOOLS = ("cve-bin-tool", "syft", "presence")


def test_ids(work: Path) -> list[str]:
    return json.loads((work / "sample" / "manifest.json").read_text())["test"]


def sample_path(work: Path, ident: str) -> Path:
    return work / "sample" / "samples" / f"{ident}.elf"


def _image_id(ref: str) -> str:
    return subprocess.run(["docker", "image", "inspect", ref, "--format", "{{.Id}}"],
                          capture_output=True, text=True, check=True).stdout.strip()


def _staged(work: Path, ids: list[str]) -> Path:
    """A directory holding only the given items (hard links, hash names)."""
    d = Path(tempfile.mkdtemp(dir=work, prefix="baseline_in."))
    os.chmod(d, 0o755)
    for i in ids:
        os.link(sample_path(work, i), d / f"{i}.elf")
    return d


def run_cbt(work: Path, ids: list[str]) -> list[dict]:
    if _image_id(CBT_IMAGE) != CBT_IMAGE_ID:
        raise SystemExit("cve-bin-tool baseline image differs from the recorded id")
    d = _staged(work, ids)
    try:
        r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--pull=never",
                            "-v", f"{d}:/in:ro", CBT_IMAGE], capture_output=True, text=True)
    finally:
        shutil.rmtree(d)
    rows, meta = [], {"unparsed_brace_lines": 0}
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:            # a log line that happens to start with '{'
                meta["unparsed_brace_lines"] += 1
                continue
            if "id" in obj:
                rows.append({"id": obj["id"], "names": sorted({p[1] for p in obj["products"]}),
                             "raw": obj["products"], "error": obj["error"]})
            else:
                meta.update(obj)
    if r.returncode != 0 or {x["id"] for x in rows} != set(ids):
        raise SystemExit(f"cve-bin-tool run incomplete (exit {r.returncode}): {r.stderr[-500:]}")
    (work / "baseline_cve-bin-tool.meta.json").write_text(json.dumps(meta, indent=1))
    return rows


def run_syft(work: Path, ids: list[str]) -> list[dict]:
    rows = []
    for n, i in enumerate(ids):
        d = _staged(work, [i])                    # one ELF per directory, as the plan says
        try:
            r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--pull=never",
                                "-e", "SYFT_CHECK_FOR_APP_UPDATE=false", "-v", f"{d}:/in:ro",
                                SYFT_IMAGE, "scan", "dir:/in", "-o", "json", "-q"],
                               capture_output=True, text=True)
        finally:
            shutil.rmtree(d)
        if r.returncode != 0:
            rows.append({"id": i, "names": [], "raw": [], "error": r.stderr[-300:]})
        else:
            arts = json.loads(r.stdout).get("artifacts", [])
            rows.append({"id": i, "names": sorted({a["name"] for a in arts}),
                         "raw": sorted([a["name"], a.get("version", ""), a.get("type", "")] for a in arts),
                         "error": None})
        print(f"syft [{n + 1}/{len(ids)}]", flush=True)
    return rows


def run_presence(work: Path, ids: list[str], db: Path) -> list[dict]:
    if H.sha256_file(db) != PRESENCE_DB_SHA256:
        raise SystemExit("presence DB differs from ci/presence-db.sha256")
    from devsecops import presence
    entries = presence.load_db(str(db))
    rows = []
    for i in ids:
        try:
            r = presence.scan(f"file:{sample_path(work, i)}", entries)
            names = sorted({f.library for f in r["report"] + r["covered_by_package"] + r["suppressed"]})
            rows.append({"id": i, "names": names, "raw": names, "error": None})
        except Exception as e:                    # recorded, never skipped
            rows.append({"id": i, "names": [], "raw": [], "error": f"{type(e).__name__}: {e}"[:300]})
    return rows


def boot(rows: list[tuple[int, int]], seed: str, tool: str, reps: int = 2000) -> dict:
    rng = random.Random(int.from_bytes(H.h(seed, "bootstrap-baseline|" + tool)[:8], "big"))
    n = len(rows)
    acc, cov = [], []
    for _ in range(reps):
        pick = [rows[rng.randrange(n)] for _ in range(n)]
        acc.append(sum(r[0] for r in pick) / n)
        cov.append(sum(r[1] for r in pick) / n)
    out = {}
    for k, vals in (("accuracy_any", acc), ("coverage", cov)):
        vals.sort()
        m = len(vals)
        out[k] = [vals[(25 * m) // 1000], vals[max(0, -(-975 * m // 1000) - 1)]]
    return out


def score(work: Path, keyring: Path) -> dict:
    truth = json.loads((work / "sample" / "truth_test.json").read_text())
    ctx = H.Ctx(work, keyring)
    seed = H.cfg()["hash"]["seed"]
    out = {}
    for tool in TOOLS:
        p = work / f"baseline_{tool}.jsonl"
        if not p.exists():
            continue
        res = [json.loads(l) for l in p.read_text().splitlines()]
        if [r["id"] for r in res] != test_ids(work):
            raise SystemExit(f"{tool}: baseline rows do not cover the test manifest in order")
        rows = []
        for r in res:
            mapped = set().union(*(ctx.sources.map_token(n) for n in r["names"])) if r["names"] else set()
            rows.append((int(truth[r["id"]] in mapped), int(bool(r["names"]))))
        n = len(rows)
        out[tool] = {"n": n, "accuracy_any": sum(r[0] for r in rows) / n, "coverage": sum(r[1] for r in rows) / n,
                     "correct": sum(r[0] for r in rows), "given": sum(r[1] for r in rows),
                     "errors": sum(1 for r in res if r["error"]), "ci95": boot(rows, seed, tool)}
    (work / "score_baselines.json").write_text(json.dumps(out, indent=1))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=[*TOOLS, "score"])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--db", type=Path)
    ap.add_argument("--keyring", type=Path)
    ap.add_argument("--limit", type=int)
    a = ap.parse_args(argv)
    H.log_command(a.work, sys.argv)
    if a.command == "score":
        print(json.dumps(score(a.work, a.keyring), indent=1))
        return 0
    ids = test_ids(a.work)[:a.limit] if a.limit else test_ids(a.work)
    rows = {"cve-bin-tool": lambda: run_cbt(a.work, ids), "syft": lambda: run_syft(a.work, ids),
            "presence": lambda: run_presence(a.work, ids, a.db)}[a.command]()
    order = {i: n for n, i in enumerate(ids)}
    rows.sort(key=lambda r: order[r["id"]])
    with open(a.work / f"baseline_{a.command}.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(f"{a.command}: {sum(1 for r in rows if r['names'])}/{len(rows)} with a name, "
          f"{sum(1 for r in rows if r['error'])} errors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
