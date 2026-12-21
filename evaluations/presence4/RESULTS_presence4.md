# Results: open-world identification v3 vs v2 (presence4)

One run on test3 (n = 400, eligible items 1101–1500), 2026-12-21. The freeze check
(FREEZE_presence4.json) passed before and after the run. The scorer is the frozen `harness4.cmd_score`;
raw numbers are in `results/score_test3.json`. Pre-registration: `PREREG_presence4.md`.

## Primary

| | difference in accuracy (b) | 95% CI (paired bootstrap, 2,000) |
|---|---|---|
| **v3 − v2** | **+8.75 pt** | **[+6.00, +11.75]** |
| v3-selfnames − v2 (ablation) | +2.25 pt | [+1.00, +3.75] |
| v3 − v3-selfnames (ablation) | +6.50 pt | [+4.25, +9.25] |

CIs are rounded outward to two decimals.

The two ablations split the gain: loader self-names alone add 2.25 pt; the wider literal provider
(Perl XS, Cython, Haskell + module names), given those names as candidates, adds 6.50 pt.

## All systems (b = report only accepted names; a = report the top candidate even if not accepted)

| system | named (b) | right (b) | accuracy (b) | precision (b) | coverage (b) | accuracy (a) |
|---|---|---|---|---|---|---|
| v2 (presence3 frozen) | 172 | 155 | 38.75% [33.75, 43.50] | 90.12% [85.54, 94.38] | 43.00% [38.25, 47.75] | 39.50% |
| **v3** (tie=weight, veto=off) | 204 | 190 | **47.50% [42.50, 52.50]** | **93.14% [89.52, 96.49]** | 51.00% [46.00, 55.75] | 52.50% |
| v3-selfnames | 180 | 164 | 41.00% [36.25, 45.75] | 91.11% [86.93, 95.11] | 45.00% [40.00, 49.75] | 52.50% |

Mode (a), co-secondary (pre-registered; v3 and v3-selfnames share the proposer, so their (a) top-1 is identical on all 400 rows):

| system | accuracy (a) | precision (a) | coverage (a) |
|---|---|---|---|
| v2 | 39.50% [34.50, 44.50] | 58.09% [52.05, 63.98] | 68.00% [63.50, 72.50] |
| v3 | 52.50% [47.50, 57.50] | 69.08% [63.73, 74.30] | 76.00% [71.75, 80.25] |
| v3-selfnames | 52.50% [47.50, 57.50] | 69.08% [63.73, 74.30] | 76.00% [71.75, 80.25] |

- Cross-tab v2 / v3 (b): both right 155, only v3 right 35, **only v2 right 0**, neither 210.
- Diagnostic: v3 on dev3 38% (selection data), on test3 47.5%. v2: dev3 27%, test3 38.75%. The test3
  draw is easier for both; the paired difference is what the comparison rests on.
- `tie` and `veto` changed no dev3 decision (all 6 grid points 38/100); the frozen tie-break kept v2's
  top-1 rule. Neither is shown to matter.

## Secondary (test3)

Right (b) by ecosystem of the truth (`harness4.ecosystem`, fixed before the run):

| ecosystem | files | v2 | v3-selfnames | v3 |
|---|---|---|---|---|
| Haskell | 33 | 0 | 0 | **20** |
| Perl XS | 16 | 0 | 5 | **9** |
| R | 10 | 1 | 3 | 3 |
| Ruby ext. | 3 | 0 | 1 | 1 |
| Python ext. | 14 | 2 | 2 | 2 |
| Go / Rust | 5 | 0 | 0 | 0 |
| other | 319 | 152 | 153 | 155 |

- v3 top-1 (b) by proposing rule: word 103, soname 34, banner 18, loader-haskell 18, error-prefix 12,
  loader-perl 9, user-agent 4, loader-r 3, copyright 1, loader-python 1, loader-ruby 1.
- v3 wrong (14): kodi ×2 (kodi-pvr-hts, kodi-visualization-shadertoy), ocaml ×3 (belenios,
  lambda-term, ocamldsort), dhcpcd5 (dhcpcd-ui), pybind11 (gr-limesdr), libiodbc2 (ruby-odbc),
  graphicsmagick (php-gmagick), libshout (libshout-idjc), redis (libnginx-mod-nchan), rcpp
  (r-bioc-deseq2), iniparser (fcitx-fullwidthchar-enhance), haproxy (elm-compiler). In 13 of 14 the
  truth was not a candidate: the accepted name is the host program, framework or upstream a
  plugin/binding/fork is built against.
- v3 abstains (b): not-corroborated 96 (truth a candidate in 53), unmapped 54, no-proposal 40,
  no-strings 2, no-orig 2, cap-exceeded 1, unsupported-format 1.
- Baselines were not re-run (PREREG).

## What this does and does not show

- Same-snapshot condition (Debian bookworm, upstream originals from the same snapshot), favourable by
  design; not a claim about other distributions or vendor builds.
- v3 was designed on presence3's spent data; dev3 chose only tie/veto, which did not matter.
- Go and Rust binaries stay unidentified (0/5).
