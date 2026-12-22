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
