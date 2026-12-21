"""presence2: RESULTS_presence2.md from the scorer outputs (score_test.json, score_baselines.json).

    python evaluations/presence2/write_results.py --work DIR

Reads only scorer outputs and the run's own records; writes numbers as they are, with the
conditions in the title and the disclosures of PREREG_presence2.md repeated by reference.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def pct(x) -> str:
    return "n/a" if x is None else f"{100 * x:.2f}%"


def ci(c) -> str:
    return "n/a" if not c else f"[{100 * c[0]:.2f}, {100 * c[1]:.2f}]"


def render(score: dict, base: dict, freeze: dict) -> str:
    p, b = score["point"], score["bootstrap"]["ci95"]
    n = p["n"]
    sel = freeze["selected"]
    L = [
        "# Results: open-world producer-source attribution (presence2)",
        "",
        "**Condition: ELF files from Debian 12 (bookworm, main, amd64), upstream originals from the same "
        "snapshot (same-snapshot condition, favourable by design).** Pre-registration: "
        "[PREREG_presence2.md](PREREG_presence2.md); freeze: [FREEZE_presence2.json](FREEZE_presence2.json) "
        f"(git {freeze.get('git', '')[:7]}). One run, n = {n} test files, setting D = {sel['D']}, "
        f"k = {sel['k']}, theta = {sel['theta']} (chosen on the dev split by the frozen rule).",
        "",
        "## Primary",
        "",
        "| | accuracy (correct top-1 / n) | 95% CI | precision | 95% CI | coverage | 95% CI |",
        "|---|---|---|---|---|---|---|",
        f"| (a) proposal only | {pct(p['accuracy_a'])} | {ci(b.get('accuracy_a'))} | {pct(p['precision_a'])} | "
        f"{ci(b.get('precision_a'))} | {pct(p['coverage_a'])} | {ci(b.get('coverage_a'))} |",
        f"| (b) proposal + corroboration | {pct(p['accuracy_b'])} | {ci(b.get('accuracy_b'))} | "
        f"{pct(p['precision_b'])} | {ci(b.get('precision_b'))} | {pct(p['coverage_b'])} | {ci(b.get('coverage_b'))} |",
        f"| **(b) − (a)** | **{100 * p['diff']:+.2f} pt** | {ci(b.get('diff'))} | | | | |",
        "",
        "Paired row bootstrap, 2,000 replicates, percentile intervals"
        + (f"; replicates left out for a zero precision denominator: {score['bootstrap']['skipped']}"
           if score["bootstrap"].get("skipped") else "") + ".",
        "",
        "## Abstain and failure reasons",
        "",
        "| side:reason | items |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in sorted(score["abstain"].items())],
        "",
        f"Residue quartiles (reported, no claim): {score['residue_quartiles']}.",
        "",
        "## Context baselines (lenient: correct when any reported name maps to the truth; no superiority claim)",
        "",
        "| tool | correct (any of) | 95% CI | items with a name | coverage 95% CI | errors |",
        "|---|---|---|---|---|---|",
        *[f"| {t} | {v['correct']}/{v['n']} = {pct(v['accuracy_any'])} | {ci(v['ci95']['accuracy_any'])} | "
          f"{v['given']}/{v['n']} | {ci(v['ci95']['coverage'])} | {v['errors']} |" for t, v in base.items()],
        "",
        "The baselines answer a different question (known products or known libraries) and are scored more "
        "leniently than (a) and (b), which must name one source package.",
        "",
        "## Not claimed",
        "",
        "Embedded-copy accuracy, versions, CVEs, vendor firmware, anything outside Debian, superiority over "
        "RelicBOM or any tool. Disclosures: PREREG_presence2.md §Disclosures (redirect amendment, auditor in "
        "place of Codex, pre-freeze smoke checks, operator saw sampled source names, dev split inspected).",
        "",
    ]
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", type=Path, required=True)
    a = ap.parse_args(argv)
    score = json.loads((a.work / "score_test.json").read_text())
    base = json.loads((a.work / "score_baselines.json").read_text())
    freeze = json.loads((HERE / "FREEZE_presence2.json").read_text())
    (HERE / "RESULTS_presence2.md").write_text(render(score, base, freeze))
    print(f"wrote {HERE / 'RESULTS_presence2.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
