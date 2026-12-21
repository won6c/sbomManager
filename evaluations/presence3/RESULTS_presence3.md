# Results: open-world identification v2 vs v1 (presence3)

**Condition: Debian 12 (bookworm, main, amd64) ELF files, upstream originals from the same snapshot
(same-snapshot condition, favourable by design).** Pre-registration: [PREREG_presence3.md](PREREG_presence3.md);
freeze: [FREEZE_presence3.json](FREEZE_presence3.json). One run on test2, n = 400 fresh files (eligible items
601–1000; no source package overlaps presence2's sample). Freeze checked before and after the run: passed.

## Primary

| on test2 (n = 400) | named (b) | right (b) | accuracy (b) | 95% CI | precision (b) | 95% CI | coverage (b) |
|---|---|---|---|---|---|---|---|
| v1 (D=5, k=5, θ=8) | 56 | 49 | 12.25% | [9.00, 15.50] | 87.50% | [77.78, 95.56] | 14.00% |
| **v2** (G=10, N=10, tie=weight) | 174 | 150 | **37.50%** | [32.75, 42.00] | 86.21% | [80.68, 91.26] | 43.50% |
| **v2 − v1 (paired)** | | | **+25.25 pt** | **[+21.00, +29.50]** | | | |

Paired row bootstrap, 2,000 replicates, percentile intervals (raw: [results/score_test2.json](results/score_test2.json)).

- Per file: both right 48, only v2 right 102, only v1 right 1, neither 249.
- v2 (a), proposal only: 37.00% accuracy at 52.30% precision (283 named, 148 right, 135 wrong); (b):
  150 right, 24 wrong. Per file, corroboration drops 29 of (a)'s right answers and gains 31 by
  re-ranking, so the hit count is about the same while most wrong names go (v1: precision 47.27% → 87.50%).
- **Selection gap:** v2 was chosen at 42/100 on dev2; on test2 it is 37.50%.

All co-secondary measures (paired row bootstrap, 2,000 replicates):

| system | side | accuracy | 95% CI | precision | 95% CI | coverage | 95% CI |
|---|---|---|---|---|---|---|---|
| v1 | (a) | 13.00% | [9.75, 16.25] | 47.27% | [37.70, 56.76] | 27.50% | [23.50, 31.75] |
| v1 | (b) | 12.25% | [9.00, 15.50] | 87.50% | [77.78, 95.56] | 14.00% | [10.75, 17.50] |
| v2 | (a) | 37.00% | [32.25, 41.75] | 52.30% | [46.71, 57.73] | 70.75% | [66.25, 75.00] |
| v2 | (b) | 37.50% | [32.75, 42.00] | 86.21% | [80.68, 91.26] | 43.50% | [38.75, 48.25] |
| v2+path | (a) | 40.75% | [36.00, 45.25] | 54.33% | [48.78, 59.60] | 75.00% | [70.75, 79.00] |
| v2+path | (b) | 42.50% | [37.75, 47.25] | 87.63% | [82.50, 92.09] | 48.50% | [43.50, 53.25] |

## Secondary

| | accuracy (b) | precision (b) |
|---|---|---|
| v2 + path tier (ablation; Debian executables are often named after their package) | 42.50% [37.75, 47.25] | 87.63% |
| v2 + path − v2 (paired) | +5.00 pt [+3.00, +7.25] | |

- v2's right-or-wrong top-1 by proposing rule (174): word 95, banner 28, soname 27, error-prefix 13,
  copyright 10, source-path 1.
- **v2's 24 wrong answers** are almost all a language runtime, framework or library the program is built
  with or binds to: rcpp ×8 (R packages), cython ×2, ghc ×2, ocaml ×2, glibc ×2 (tini, sash: static
  binaries), libsdl2 (haskell-sdl2), subversion (kdesvn), tkrzw (tkrzw-python), googletest
  (llvm-toolchain-15), lasso (libapache2-mod-auth-mellon), gimp (ddrescueview), pidgin (synapse), gdb (crash).
  v1's 7 wrong answers are of the same kind (ghc ×2, libsdl2, pugixml, flatbuffers, grpc, qfits).
- Lineage near misses (same name, different trailing version): 0 for every system.
- v2 abstains (226): not-corroborated 105, unmapped 67, no-proposal 45, no-strings 5, no-orig 3,
  cap-exceeded 1. v1 abstains (344): unmapped 175, no-proposal 107, not-corroborated 49, no-strings 8,
  no-orig 3, cap-exceeded 2. The bottleneck moved from proposal to acceptance.

## Context baselines (lenient any-of; same files and images as presence2; no superiority claim)

| tool | right (any reported name) | items with a name |
|---|---|---|
| cve-bin-tool 3.4 | 3/400 | 28/400 |
| Syft | 0/400 | 15/400 |
| fingerprint-DB presence | 0/400 | 3/400 |

They target known products and known libraries, not the producer of an arbitrary Debian ELF.

## Not claimed

Anything outside Debian or outside the same-snapshot condition, vendor firmware, versions, CVEs,
embedded-copy detection, superiority over any tool. Disclosures: PREREG_presence3.md §Disclosures.

Reviewed by an independent auditor sub-agent (Codex unavailable): every number recomputed from the raw
rows matched; Accept. Its three presentation notes (full interval table, exact package name, per-file
churn under corroboration) are applied above.
