# Spent-data probe of the string index (2026-12-22)

Data: the 800 files of presence4 test3 and presence5 test4, both already used. These are development numbers,
not a result for fresh files. Nothing fresh was opened. The files and the index come from the same Debian
snapshot, so versions match exactly; files built from other versions or outside Debian should score lower.

Index: 21,143 sources tried, 21,079 built, 64 left out (56 over the size cap, 8 unsupported format),
16.8M source-string entries, 168 MB. Build 7,702 s with 7 processes.
Checks: `core.decide` gave the same answer on 40 of 40 re-decided files over the whole grid; engine 4
matched its recorded test4 answers on all 400.

| θ / margin | right of 800 | gained | lost | precision | names given, truth absent: both | test3 | test4 |
|---|---|---|---|---|---|---|---|
| engine 4 | 428 (53.50%) | | | 95.75% | 8.38% | 7.00% | 9.75% |
| 8 / 1.5 | 581 (72.62%) | 157 | 4 | 96.19% | 22.88% | 20.25% | 25.50% |
| 8 / 2 | 567 (70.88%) | 142 | 3 | 96.43% | 20.00% | 18.00% | 22.00% |
| 8 / 3 | 561 (70.12%) | 133 | 0 | 96.56% | 17.12% | 15.25% | 19.00% |
| 12 / 1.5 | 569 (71.12%) | 144 | 3 | 96.60% | 20.12% | 18.75% | 21.50% |
| 12 / 2 | 556 (69.50%) | 130 | 2 | 96.70% | 17.50% | 16.50% | 18.50% |
| 12 / 3 | 550 (68.75%) | 122 | 0 | 96.66% | 15.88% | 14.75% | 17.00% |
| 16 / 1.5 | 554 (69.25%) | 129 | 3 | 96.68% | 18.50% | 17.75% | 19.25% |
| 16 / 2 | 541 (67.62%) | 115 | 2 | 96.78% | 16.25% | 15.75% | 16.75% |
| 16 / 3 | 536 (67.00%) | 108 | 0 | 96.75% | 14.88% | 14.00% | 15.75% |

Against the stop rules: gain (≥ +5 points) and precision (≥ 93%) pass everywhere. The absent-truth limit
(≤ 15%) passes at one point of nine, 16 / 3, with 119 files where 120 are allowed, and that point is over the
limit on test4 alone. Read literally the probe passes; it is not a margin to spend fresh files on.

What the false names are, at 16 / 3: 60 of the 119 are engine 4's own names; 59 are new or changed. Most of the
59 look like a relative that shares code (raxml → examl, screen → eterm, xpdf → texlive-bin, psi4 → psicode),
judged by name only. With the truth present the same rule makes 3 new wrong names in 800 (pyscard → freerdp2,
yorick-hdf5 → r-bioc-rhdf5, vmfs-tools → vmfs6-tools).

## Proposed next step (not run, needs approval)

**Why.** The margin compares a candidate with its rivals. When the true source is missing there is no rival, so
the margin has nothing to compare. What is left unused is the part of the file the candidate does *not* explain.

**Rule.** For a file, U = its strings that the index would look up, minus those held by more than 20 sources;
strings held by no source stay in U. share(c) = |strings of U that c holds| / |U|. An index candidate is accepted
only if share ≥ s as well. Engine 4's own candidates are not touched.

**Test on spent data.** Choose on test3, then look at test4 once with the chosen point.
Grid: θ {8, 16} × margin {2, 3} × s {0.1, 0.2, 0.3, 0.4}. Choose the most right answers among points with
absent-truth ≤ 12% on test3 (3 points of headroom) and precision ≥ 93%.
Go on to a freeze only if, on test4, absent-truth ≤ 15%, net gain ≥ +5 points and precision ≥ 93%.
Both sets are spent and the table above has been seen, so test4 is a check against overfitting, not evidence.

**If it fails.** Engine 4 stays the default and the index is offered only as a "similar source" hint that is
never reported as a component. The 15% limit is not raised.

### rev2 (critic: Go-with-fixes; table and stop-rule reading reproduced)

- **U cannot be computed from `index.bin` (accepted).** Strings with more than 20 holders are dropped at build
  time, so "held by none" and "held by many" look the same. Fix: also store the keys of those common strings
  (from the per-source key files already on disk, no download), and leave exactly them out of U.
- **The critic's own fix, U = strings with at least one holder, is rejected.** It drops the strings nobody holds,
  which are the evidence that the true source is missing. In the absent-truth test a string held only by
  the hidden source must count as held by nobody; otherwise the test would use knowledge a real run lacks.
- **Headroom.** On test3, 24 of the 56 absent-truth names at 16 / 3 are not index names, a floor of 6%. The 12%
  target needs 8 of the 32 index names removed. Engine 4's own names stay as they are.
- **Limit.** Relatives that really hold most of the file (psi4 → psicode) will still pass.

## Result of the share rule (2026-12-22, approved; same 800 spent files)

Chosen on test3: θ 8, margin 3, share 0.3. `core.decide` agreed on 40 of 40 re-decided files, and share 0 repeated
the first probe on all 800. test4 was looked at once, at the chosen point.

| | right | gained / lost | precision | names given, truth absent |
|---|---|---|---|---|
| test3, engine 4 | 198 of 400 | | 96.12% | 7.00% |
| test3, 8 / 3 / 0.3 (chosen here) | 266 (+17.00 points) | 68 / 0 | 97.44% | 12.00% |
| test4, engine 4 | 230 of 400 | | 95.44% | 9.75% |
| test4, 8 / 3 / 0.3 | 283 (+13.25 points) | 53 / 0 | 95.61% | **15.00%** (60 files) |

**It passes with nothing to spare:** 60 names where 60 are allowed. A set with the same true rate would go over
15% about half the time (95% interval for 60 of 400: 11.8–18.8%). On test4 the rule took the same
θ / margin from 19.00% to 15.00%, at the price of 8 right answers.

Of the 60, 37 are engine 4's own names, 2 replace another name of engine 4, and 21 are new. By proposer: 28 `word`,
23 `index`, 9 others. So most of what is left does not come from the index.

## Next step, last one on spent data (not run, needs approval)

**Why.** Engine 4 accepts a source the file merely names once 5 strings match, however much of the file stays
unexplained. The share rule does not apply to it today.

**Rule.** Index rule fixed at 8 / 3 / 0.3. A candidate proposed from a string (`word` and the five v1 rules) also needs
share ≥ w. `soname`, `loader` and `go-path` candidates stay exempt: there the file declares its own name.
This is a new engine; engines 1–4 do not change. It can now lose files engine 4 gets right, and those are counted.

**Test.** w in {0.05, 0.1, 0.2, 0.3}. Choose on test3: the most right answers with absent-truth ≤ 10% and precision
≥ 93%. Then test4 once at that point; go on only if absent-truth ≤ **12%**, precision ≥ 93%, net gain over
engine 4 ≥ +5 points. 12% rather than 15%, because at a true 12% a fresh 400 exceeds 15% only about 3% of the time.
test4 has now been looked at twice, so this is a weaker check than before; only fresh files settle it.

**If it fails.** No more tuning on spent data: engine 4 stays the default, the index is a "similar source" hint only.

### rev2 of the next step (critic: Go; figures reproduced)

- The share test on string-proposed candidates comes last: also for those the ratio rule accepted (2 of the names on
  test4). A rejected candidate still counts as a rival in the index margin.
- The 64 sources missing from the index have share 0, so they can no longer be named from a string. Of the 97 right
  `word` answers on test4, 1 is such a source.
- Go files are exempt: their strings are not separated, so no share exists.

## Result of the last spent-data probe (2026-12-22, approved)

| | right | gained / lost | precision | names given, truth absent |
|---|---|---|---|---|
| test3, w 0.05 (chosen here) | 265 of 400 (+16.75 points) | 68 / 1 | 98.51% | 9.00% |
| test4, engine 4 | 230 of 400 | | 95.44% | 9.75% |
| test4, w 0.05 | 278 (+12.00 points) | 53 / 5 | 97.20% | **10.75%** (43 files) |

All three conditions hold (≤ 12%, ≥ 93%, ≥ +5 points). `core.decide` agreed on 40 of 40; w = 0 repeated the share probe
on all 800. Lost against engine 4, all six now unnamed: littler; qabcs, digikam, threadscope, pandas, sooperlooper.
digikam has share 0 (cause not looked into); the others hold 3–5% of their file.
Tuning on spent data ends here.

## Dry run of the round runner (spent test4, before the freeze)

`openworld_round.py ... dryrun` and `drycheck`: all 400 files, three systems, truth present and hidden, give the
answers recorded by the last probe. Engine 5: 278 right, 43 named with the truth hidden; engine 4: 230 and 39.
