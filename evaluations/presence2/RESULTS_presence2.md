# Results: open-world producer-source attribution (presence2)

**Condition: ELF files from Debian 12 (bookworm, main, amd64), upstream originals from the same snapshot (same-snapshot condition, favourable by design).** Pre-registration: [PREREG_presence2.md](PREREG_presence2.md); freeze: [FREEZE_presence2.json](FREEZE_presence2.json) (git f6fceea). One run, n = 400 test files, setting D = 5, k = 5, theta = 8 (chosen on the dev split by the frozen rule).

## Primary

| | accuracy (correct top-1 / n) | 95% CI | precision | 95% CI | coverage | 95% CI |
|---|---|---|---|---|---|---|
| (a) proposal only | 10.2% | [7.5, 13.2] | 44.6% | [34.5, 54.2] | 23.0% | [19.0, 27.0] |
| (b) proposal + corroboration | 10.2% | [7.5, 13.2] | 89.1% | [79.2, 97.6] | 11.5% | [8.5, 14.5] |
| **(b) − (a)** | **+0.0 pt** | [-1.2, 1.2] | | | | |

Paired row bootstrap, 2,000 replicates, percentile intervals.

## Abstain and failure reasons

| side:reason | items |
|---|---|
| a:no-proposal | 109 |
| a:no-strings | 20 |
| a:unmapped | 179 |
| b:cap-exceeded | 1 |
| b:no-orig | 2 |
| b:no-proposal | 109 |
| b:no-strings | 20 |
| b:not-corroborated | 43 |
| b:unmapped | 179 |

Residue quartiles (reported, no claim): [1.0, 1.0, 1.0].

## Context baselines (lenient: correct when any reported name maps to the truth; no superiority claim)

| tool | correct (any of) | 95% CI | items with a name | errors |
|---|---|---|---|---|
| cve-bin-tool | 4/400 = 1.0% | [0.2, 2.0] | 18/400 | 0 |
| syft | 0/400 = 0.0% | [0.0, 0.0] | 8/400 | 0 |
| presence | 1/400 = 0.2% | [0.0, 0.8] | 4/400 | 0 |

The baselines answer a different question (known products or known libraries) and are scored more leniently than (a) and (b), which must name one source package.

## Not claimed

Embedded-copy accuracy, versions, CVEs, vendor firmware, anything outside Debian, superiority over RelicBOM or any tool. Disclosures: PREREG_presence2.md §Disclosures (redirect amendment, auditor in place of Codex, pre-freeze smoke checks, operator saw sampled source names, dev split inspected).
## Reading

- **Primary: no accuracy difference.** (b) and (a) each name the right source package for 41 of 400 files
  (10.25%); the paired difference is 0.0 pt, 95% CI [−1.25, +1.25].
- **What corroboration changes is the error rate, not the hit count.** (a) gives a name for 92 files and is
  right on 41 (44.6%); (b) gives a name for 46 and is right on 41 (89.1%, CI [79.2, 97.6]). Of the 46 files
  where (a) named something and (b) abstained, 42 were wrong and 4 right; on 4 more files (b) replaced a wrong
  (a) top-1 with the right one (re-ranking by corroboration weight), which is why the hit counts tie.
- **(b)'s 5 errors** are a library or framework the program is built on, or a sibling release: mesa for
  view3dscene, juce for giada, libquotient for neochat, gmsh for getdp, musescore2 for musescore3 — the same
  embedded-component and lineage confusions seen on the dev split.
- **The bottleneck is proposal, not acceptance**, as on the dev split: 308 of 400 files never reach a
  candidate (179 proposals that map to no source package, 109 no proposal, 20 no strings).
- **Context baselines**, same 400 files, lenient any-of scoring: cve-bin-tool 4 correct (18 named), Syft 0
  (8 named), the fingerprint-DB presence step 1 (4 named). They were built for known products and known
  libraries, not for naming the producer of an arbitrary Debian ELF, so this shows the gap the step targets,
  not that it beats those tools at their own task.
- Residue quartiles are all 1.0: most files have no accepted top-1 (residue is 1.0 by definition then), so it
  says nothing here.

Raw scorer outputs: [results/score_test.json](results/score_test.json),
[results/score_baselines.json](results/score_baselines.json).
