# Pre-registration: open-world identification v2 vs v1 (presence3)

Status: **measurement package; frozen in FREEZE_presence3.json before the test2 run; the run starts
only after the learner approves.** This file is frozen with the package and is not edited after the run.

## Question

On Debian 12 (bookworm, main, amd64) ELF files, with upstream originals from the same snapshot
(same-snapshot condition, favourable by design): does v2's proposal stage (DT_SONAME, word match,
background-derived generic filter) name the producing source package more often than v1, with the
same acceptance test?

## Systems

| | proposal | acceptance | top-1 among accepted | setting |
|---|---|---|---|---|
| v1 | 5 rules (`propose.py`, frozen by presence2) | `corroborate()` | largest weight | D=5, k=5, θ=8 (presence2) |
| v2 | soname > 5 rules > word, generic filter G, N candidates (`propose2.py`) | same `corroborate()` | `tie` rule | D=5, k=5, θ=8; G, N, tie from dev2 |
| v2+path (ablation) | v2 + file base name tier | same | same | v2's |

Selected on dev2 by the frozen rule (most correct; ties smaller N, `weight`, larger G):
**G = 10, N = 10, tie = weight** (dev2: 42/100; all 12 points 40–42; `DEV2.md`).

## Data

presence2's frozen population and order continued (stage1.json `sample`): items 1–500 equal
presence2's manifest (checked), dev2 = items 501–600, **test2 = items 601–1000 (n = 400)**; no source
package overlaps presence2's sample. 2,537 sources examined in all. Truth = Source field of the
chosen binary package. The runner reads only `<id>.elf` (and, for the ablation only, the file's path).

## Measures (test2)

- **Primary:** accuracy(v2 b) − accuracy(v1 b), paired row bootstrap 95% CI, 2,000 replicates, seed
  rule and percentile indices in stage1.json.
- Co-secondary: accuracy, precision, coverage with CIs for v1 (a, b), v2 (a, b), v2+path (a, b).
- Diagnostic: dev2 accuracy of the selected point (42%) next to its test2 accuracy.
- Secondary: v2+path − v2 (paired), lineage near misses (listed), v2 top-1 by proposing rule,
  abstain reasons.
- Context baselines, same files, same images and lenient any-of scoring as presence2
  (cve-bin-tool 3.4, Syft, fingerprint-DB presence). No superiority claim.
- No success or failure wording is fixed in advance.

## Disclosures

1. v2 was designed after seeing presence2's dev split and test results; neither evaluates v2.
2. Codex was unavailable (model error); auditor sub-agents reviewed the plan (Go-with-fixes, applied:
   grid 540 -> 12, sample procedure, paired scorer) and this package.
3. Amendment 1 (AMENDMENT_1.json): decompression errors classed `unsupported-format` in the harness
   for v1 and v2 alike, made during the first dev2 item before any decision was seen.
4. The operator saw dev2 decisions and errors (DEV2.md); test2 truth is not opened before the run.
5. presence2's PREREG status line was edited after its run and restored (05d8590); no presence2 number changed.
