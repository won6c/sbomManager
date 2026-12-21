# Plan: open-world identification v2 (presence3) — rev2 (auditor Go-with-fixes applied)

Date 2026-12-21. Repo ~/work/sbomManager. v1 = `src/binsbom/openworld/*` as frozen in
`evaluations/presence2/STAGE1_FREEZE.json`, measured once (RESULTS_presence2.md):
accuracy (a) = (b) = 10.25% (41/400); precision (a) 44.6% -> (b) 89.1%; 308/400 files never reach
a candidate (179 unmapped proposals, 109 no proposal, 20 no strings). Bottleneck = proposal.

## 0. Question (unchanged) and what v2 changes

Same estimand as presence2: name the Debian source package that produced an ELF file, from the file
alone, accepting a name only when the upstream `.orig` source corroborates it. v2 changes **only the
proposal stage and the top-1 tie rule**; the corroboration test (V = literals − df>D − proposing
strings − strings containing the name; accept if >= k full matches and Σ1/df >= θ) is unchanged.

## 1. Evidence for the changes (design data: the OLD dev split + the spent v1 test outcome)

Probe on the 100 old dev files (truth among candidates, any rank):

| proposal sources | truth among candidates |
|---|---|
| v1 rules | 11 |
| + DT_SONAME tokens | 25 |
| + word match (top 5) | 45 |
| + file basename | 53 |

- DT_SONAME present in 33/100; maps to truth in 17.
- `.gnu_debuglink` present in 95/100, maps to truth in 0 (Debian names it by build-id) -> **not used**.
- DT_NEEDED maps to truth in 6 but names dependencies, i.e. exactly the embedded-library confusion -> **not used**.
- Word match: words `[A-Za-z][A-Za-z0-9+_-]{3,}` in the file's strings that `Sources.map_token` maps to a
  source package, ranked by the number of strings containing the word: truth in top 5 / 10 / 20 = 31 / 38 / 41.
- v1 test errors (seen, test is spent): 5/5 were a base library or sibling release (mesa for view3dscene,
  juce for giada, libquotient for neochat, gmsh for getdp, musescore2 for musescore3). Because the v1 top-1 is
  "largest weight", a big embedded library outweighs the program.

**Disclosure:** v2 was designed after seeing the old dev split and the v1 test results; neither can
evaluate v2. v2 is measured only on fresh files (§4).

## 2. v2 design

Code lives in new modules; **no v1 file changes** (v1 must stay runnable for the paired comparison
and its freeze must keep passing).

### 2.1 `openworld/selfname.py`
- Read PT_DYNAMIC / `.dynamic` + its string table (bounds-checked, 32/64, LE/BE; reuse `elfread`),
  return DT_SONAME (tag 14) only.
- SONAME `libX[-ver].so[.N]` -> tokens `libX<N>`, `libX-<N>`, `libX`, `X` (Debian policy §8.1 shared
  library package naming is a convention; documented as such, not derived).

### 2.2 `openworld/propose2.py` — tiered candidates
| tier | rule | source |
|---|---|---|
| 1 | `soname` | DT_SONAME tokens |
| 2 | v1's 5 rules | unchanged regexes, with the generic-word filter below |
| 3 | `word` | word match, ranked by count of strings containing the word |
| (4) | `path` | file basename (`.so*`/extension stripped, `lib` prefix ±) — **ablation only**, see §4.3 |

- **Generic-word filter (data-driven, from the background fold only):** a word/token is generic if it
  maps to some source package and appears in the strings of >= G background source packages
  (G in grid). Built once from the presence2 background package list (`background/packages.tsv`,
  same 2,000 popcon packages, re-streamed). Replaces a hand-written stop list; `Usage`, `ERROR`,
  `basic_string`, `http` are expected to fall out of it, not to be listed.
- Candidate list = tiers in order, dedup by source package, first `N` (N in grid {5, 10}). `propose2`
  takes N as a parameter; `propose.py` and `spec.TOP_CANDIDATES` are unchanged.
- Word regex `[A-Za-z][A-Za-z0-9+_-]{3,40}` (min 4, deliberately longer than v1's `_WORD` min 3 because
  the word rule fires on any string, not only inside a rule's context), lower-cased.
- Generic table: built from the 2,000 background packages by streaming each `.deb` again, recording per
  source the set of words (v1-rule tokens and word-rule words) that map to some source package; stored
  as `presence3_work/background/generic_words.tsv` (`word<TAB>n_sources`, sorted), resumable per package
  (`generic_status.jsonl`), sha256 in the v2 freeze.
- No path-based record lookup: Contents path->package and build-id lookups are records, not
  identification, and stay out (as in v1).

### 2.3 Top-1 among accepted candidates (`decide2`)
- `weight` (v1): largest Σ1/df, ties by rank.
- `tier`: best (lowest) tier among accepted, then largest weight.
- Chosen on the new dev split (grid), not fixed.

### 2.4 Grid and selection (new dev split only)
The acceptance test is unchanged, so **D, k, θ stay at v1's frozen (5, 5, 8)**; only the proposal and
tie parameters are searched: G {10, 20, 50} × N {5, 10} × tie {weight, tier} = **12 points** (v1 searched 45).
Objective: max correct (b); ties -> smaller N (fewer downloads), then `weight` (v1's rule), then
larger G (removes fewer words, the weaker intervention).
If every point gives 0 correct, the selected point still goes to test2 (testing the null); the design is
not iterated on dev2.
Literal sets for the union of all candidates are fetched once and cached (as v1).

## 3. Engineering
- `engine.identify_bytes_v2` beside v1; `devsecops.openworld_presence --version {1,2}` (default stays 1
  until v2 is measured).
- Tests: synthetic ELF with DT_SONAME (32/64, LE/BE, truncated tables), tier ordering, generic filter,
  tie rules, v1 untouched (presence2 freeze check still passes).
- Stage-1 freeze for v2 (`evaluations/presence3/STAGE1_FREEZE.json`) before any fresh file is read.
- Disk: re-streaming 2,000 background debs ~ same as v1 background build (streamed, not stored);
  stop below 15 GB on C:.

## 4. Measurement (fresh files; plan to be approved by the learner before running)

### 4.1 Data
- Same snapshot, keyring, background df, fold rule and ordering as presence2.
- **Procedure:** copy presence2's `sample/status.jsonl` (sha256 recorded in the v2 freeze) into the new
  work dir, run the unchanged sampling loop with `eligible_count = 1000`; it re-uses the recorded status for
  the 1,227 sources already examined and continues the same `sha256(seed|source)` order. Eligible items
  1–500 are presence2's (checked identical to its manifest); **items 501–600 = dev2, 601–1000 = test2.**
  No source package from presence2's sample is reused. Continuing a sha256 order is a fresh draw from
  the same population.
- Built after the v2 stage-1 freeze; test2 truth not opened before the run.

### 4.2 Pre-deadline scope (learner's instruction 12-21: dev numbers before the deadline)
- Build dev2/test2, run the grid on dev2, report dev2 numbers (v1 and v2 on the same 100 files).
- test2 run = separate approval.

### 4.3 Measures on test2 (when approved)
- One presence3 harness runs **both** engines per item: v1 = `engine.identify_bytes` with its frozen
  (5, 5, 8) and v1 proposal; v2 = `identify_bytes_v2` with the dev2-selected point; one row per item id
  (`run_test2.jsonl`: v1 and v2 fields side by side), resumable, order-checked.
- **Primary:** accuracy of v2 (b) − accuracy of v1 (b), paired row bootstrap 95% CI (2,000 reps) over
  rows `(v1_correct_b, v2_correct_b)` — new `score_paired`, same seed rule and percentile indices.
- Diagnostic: dev2 accuracy of the selected point reported next to its test2 accuracy (selection gap).
- Secondary: lineage-near misses (top-1 shares the truth's name stem, e.g. musescore2/musescore3) counted
  and listed, not scored as correct.
- Co-secondary: precision and coverage of v1 (b), v2 (a), v2 (b).
- Secondary ablation: v2 + `path` tier (reported separately; Debian executables are often named after
  their package, so this is favourable to Debian and is not the headline).
- Abstain reasons; per-tier source of the accepted top-1.
- Context baselines re-run on test2 (cve-bin-tool, Syft, fingerprint presence; lenient any-of), same images.
- No success wording fixed in advance.

## 5. Known limits
- Same-snapshot, Debian-only reference; vendor firmware not measured.
- Word match favours files whose strings mention their own name; SONAME exists only for shared libraries.
- More candidates = more `.orig` downloads (cached per source).
- Lineage (musescore2 vs 3) is not addressed.
