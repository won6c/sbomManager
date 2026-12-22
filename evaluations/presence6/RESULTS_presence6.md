# Results: engine 5 (string index) vs engine 4 on 400 fresh files (test5)

One run, 2026-12-22/23, at tag `presence6-frozen`; the freeze check passed before the run, after it and before scoring. No
timeout, no failed download, nothing retried, no amendment. Full output: `results/score_test5.json`.

| | engine 4 | **engine 5** | index without the 0.05 rule |
|---|---|---|---|
| right | 203 (50.75% [45.75, 55.75]) | **266 (66.50% [61.75, 71.25])** | 267 (66.75%) |
| named | 215 | 272 | 277 |
| precision | 94.42% [91.07, 97.21] | **97.79% [95.86, 99.28]** | 96.39% |
| named with the truth hidden (all false) | 30 (7.50%) | **29 (7.25% [5.00, 9.75])** | 46 (11.50%) |

- **Primary:** +15.75 points, 95% CI [12.25, 19.25]: above 0. 64 files gained, 1 lost (pymatgen, by the 0.05 rule).
- **Safety:** 29 of 400, limit 60. Met.
- **Decision (fixed before the sample was drawn): engine 5 becomes the default.**
- All 64 gained files were named by the index; in 61 of them engine 4 had given no name, in 3 a wrong one.
- The 0.05 rule cost 1 right answer and removed 4 wrong ones; with the truth hidden it removed 17 false names.

Wrong names of engine 5 (6): ghc for haskell-debian, freesasa for python-freesasa, iraf for iraf-mscred and for
iraf-rvsao, libctl for mpb, orthanc for orthanc-neuro. Mostly the parent project of a plugin or binding.

Still unnamed: 128 files (103 not corroborated, 12 without a proposal, 13 for other reasons).

## Limits

- Index and files come from the same Debian snapshot, so versions match exactly. Other versions, distributions and
  vendors are not measured and should score lower.
- It still names only indexed sources. What changed is where the list comes from: every source of a distribution,
  generated, instead of a hand-made set.
- "Truth hidden" goes by package name. Some false names there are the same code under another name (elogind for
  systemd, mew-beta for mew); they count as false all the same.
- test5 was harder than test4 for engine 4 (50.75% against 57.50%); only the paired difference compares the engines.
