# Pre-registration: open-world identification v3 vs v2 (presence4)

Status: **measurement package; frozen in FREEZE_presence4.json before the test3 run.** This file is
frozen with the package and is not edited after the run.

## Question

On Debian 12 (bookworm, main, amd64) ELF files, with upstream originals from the same snapshot
(same-snapshot condition, favourable by design): does v3 (loader self-names; Perl XS, Cython and
Haskell literals in the acceptance test) name the producing source package more often than v2?

## Systems

| | proposal | literal provider | top-1 | setting |
|---|---|---|---|---|
| v2 | presence3's `propose2` | v1 lexer (C/C++) | weight | D=5, k=5, θ=8, G=10, N=10 (presence3 frozen) |
| v3 | `propose3`: loader self-names (tier 1) + v2's tiers | `lexer3` (C/C++, .xs, Cython, Haskell + module names) | `tie`, `veto` | as v2; tie, veto from dev3 |
| v3-selfnames (ablation) | `propose3` | v1 lexer | v3's | v3's |

Selected on dev3 by the frozen rule: **tie = weight, veto = off** (all 6 points 38/100; DEV3.md).

## Data

The frozen population and order continued (stage1.json `sample`): items 1–1000 equal presence2 +
presence3 manifests (checked), dev3 = items 1001–1100, **test3 = items 1101–1500 (n = 400)**; no
source package overlaps an earlier sample. 3,867 sources examined in all. Truth = Source field of the
chosen binary package. The runner reads only `<id>.elf`.

## Measures (test3)

- **Primary:** accuracy(v3 b) − accuracy(v2 b), paired row bootstrap 95% CI, 2,000 replicates,
  presence3's `score_paired` with seed `presence2-2026-12-21|presence4`.
- Co-secondary: accuracy, precision, coverage with CIs for v2 and v3 (a, b) and v3-selfnames.
- Ablations (paired, same procedure): v3-selfnames − v2; v3 − v3-selfnames.
- Diagnostic: dev3 accuracy of the selected point (38%) next to its test3 accuracy.
- Secondary: right (b) per ecosystem (`harness4.ecosystem`, fixed), v3 top-1 by proposing rule,
  abstain reasons, wrong answers listed.
- Stop rule for the improvement loop (learner's): if the primary CI contains 0, no further round of
  this kind. No success or failure wording is fixed in advance.
- Baselines are not re-run (cve-bin-tool, Syft, fingerprint presence: 0–4 of 400 right twice).

## Disclosures

1. v3 was designed on presence3's dev2 and test2 (spent); neither evaluates v3.
2. The Haskell module-name rule and `.chs`/`.hsc` were added after a dry run on 12 spent dev2 files,
   before the stage-1 freeze and before any fresh file was read.
3. Codex was unavailable (model error); a critic sub-agent reviewed the plan (Go-with-fixes, applied:
   v3-selfnames ablation, private `PyInit__*` skipped, limits listed) and this package.
4. The operator saw dev3 decisions (DEV3.md); test3 truth is not opened before the run.
