# Results: Debian matcher

Pre-registered in PREREG_debmatch.md; inputs frozen in FREEZE_debmatch.json. Disclosures (fixed before the run):

1. The matching rules were fixed after comparing every Debian 12 record of the same frozen Grype DB with the tracker snapshot; the five images only select package/version combinations from that inspected record set. Q2 is a locked descriptive agreement study on images not used in development, not an independent validation of the rules, and not an accuracy figure. Grype is not ground truth.
2. The first 300 sampled Q1 pairs were compared in a pre-freeze dry run (all agreed).
3. The 1,225 edge pairs were written and used during development (reported apart). The 3,000-pair `dpkg_random.txt` check (seeded generator, not tracker versions) runs in the unit tests and passed; it did not lead to any change of the dpkg code.
4. Image set amended from the plan before any measurement pull: `debian:12-slim` (same tag as the development image) and `python:3.12-slim-bookworm` (used in a development cross-check) were replaced by `ruby:3.3-slim-bookworm` and `php:8.3-cli-bookworm`. No other candidate was resolved or inspected.
5. Dry runs of the Q2 mechanics used only the development image `debian@sha256:e67eeead…`.
6. TEMP ids and the `linux` source were set apart after their size was known; the sensitivity table includes them.
Scope: no claim beyond Debian 12, these five images and this tracker / Grype DB snapshot pair.

Attempts: [{"event": "start", "attempt": 1, "time": 1797425316.6534345, "argv": ["run_debmatch.py", "run"]}, {"event": "end", "attempt": 1, "time": 1797425901.8779793, "exit": 0, "raw_manifest_sha256": "610e6ed749f3aee22d42ca7cf433ef59cbdbc3c7016e0e9f0a305ba9ba735a3a"}]

## Q1. dpkg version ordering (truth: `dpkg --compare-versions`, dpkg 1.21.23 in debian@sha256:e67ee…)

- Sampled pairs (tracker versions; the first 300 were compared in a dry run): agree 20000/20000 = 1.0000; dpkg relations {'<': 9926, '>': 10074}
- The same without the first 300 pairs (compared in a pre-freeze dry run): agree 19700/19700 = 1.0000
- Edge pairs (`dpkg_edge.txt`, written and used during development; reported apart): agree 1225/1225 = 1.0000

| stratum (tags of the two versions) | pairs | agree |
|---|---|---|
| epoch×epoch | 1044 | 1044 |
| epoch×tilde | 1307 | 1307 |
| epoch×plus | 2334 | 2334 |
| epoch×lead0 | 978 | 978 |
| epoch×norev | 953 | 953 |
| epoch×none | 2365 | 2365 |
| tilde×tilde | 761 | 761 |
| tilde×plus | 1801 | 1801 |
| tilde×lead0 | 817 | 817 |
| tilde×norev | 769 | 769 |
| tilde×none | 1566 | 1566 |
| plus×plus | 1753 | 1753 |
| plus×lead0 | 1262 | 1262 |
| plus×norev | 1200 | 1200 |
| plus×none | 3556 | 3556 |
| lead0×lead0 | 561 | 561 |
| lead0×norev | 608 | 608 |
| lead0×none | 852 | 852 |
| norev×norev | 541 | 541 |
| norev×none | 836 | 836 |
| none×none | 3045 | 3045 |

Every disagreement (a, b, dpkg, ours):

- none

## Q2. Agreement with Grype (registered table; unit: image, binary package, version, id; namespace debian:distro:debian:12)

| image | ours | grype | both | ours_only | grype_only | suppressed | dup_rows | linux_ours | linux_grype | temp | undetermined | not_assessed | kernel_headers |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| nginx:bookworm (`sha256:8adbdcb969e2…`) | 802 | 773 | 773 | 28 | 0 | 1 | 0 | 0 | 0 | 34 | 6 | 0 | 0 |
| postgres:16-bookworm (`sha256:8689d381567b…`) | 562 | 521 | 521 | 40 | 0 | 1 | 0 | 0 | 0 | 18 | 5 | 0 | 0 |
| node:20-bookworm-slim (`sha256:2cf067cfed83…`) | 309 | 304 | 304 | 4 | 0 | 1 | 0 | 0 | 0 | 16 | 4 | 0 | 0 |
| ruby:3.3-slim-bookworm (`sha256:b5a2eaadcdde…`) | 264 | 259 | 259 | 4 | 0 | 1 | 0 | 0 | 0 | 15 | 4 | 0 | 0 |
| php:8.3-cli-bookworm (`sha256:ab657f49471e…`) | 1274 | 1233 | 1233 | 40 | 0 | 1 | 0 | 0 | 0 | 18 | 7 | 0 | 23635 |
| **total** | 3211 | 3090 | 3090 | 116 | 0 | 5 | 0 | 0 | 0 | 101 | 26 | 0 | 23635 |

Disagreement causes (first rule that applies, PREREG §Q2):

| side:cause | count |
|---|---|
| ours-only:data-coverage | 116 |

Fix state on agreed matches (ours | Grype):

| pair | count |
|---|---|
| fixed|fixed | 527 |
| not-fixed|not-fixed | 1603 |
| wont-fix|wont-fix | 960 |

Unexplained rows (each needs a written judgement from the tracker entry and the Grype record; judgements are added below this list in a separate, dated section, not edited into it):

- none

## Q2 sensitivity: TEMP ids and the linux source included

| image | ours | grype | both | ours_only | grype_only | suppressed |
|---|---|---|---|---|---|---|
| nginx:bookworm (`sha256:8adbdcb969e2…`) | 836 | 773 | 773 | 62 | 0 | 1 |
| postgres:16-bookworm (`sha256:8689d381567b…`) | 580 | 521 | 521 | 58 | 0 | 1 |
| node:20-bookworm-slim (`sha256:2cf067cfed83…`) | 325 | 304 | 304 | 20 | 0 | 1 |
| ruby:3.3-slim-bookworm (`sha256:b5a2eaadcdde…`) | 279 | 259 | 259 | 19 | 0 | 1 |
| php:8.3-cli-bookworm (`sha256:ab657f49471e…`) | 1292 | 1233 | 1233 | 58 | 0 | 1 |
| **total** | 3312 | 3090 | 3090 | 217 | 0 | 5 |

Disagreement causes (first rule that applies, PREREG §Q2):

| side:cause | count |
|---|---|
| ours-only:data-coverage | 217 |

## Secondary description (added 2026-12-16 after scoring; not part of the registered tables)

- The 116 ours-only rows (data-coverage) are 10 distinct CVE ids, all tracker status `open` with urgency
  `not yet assigned`, sources `krb5` (72 rows), `perl` (44): CVE-2026-131917, -131918, -138338,
  -139841, -139842, -139843, -139845, -144713, -144714, -144716. These are the 10 open, non-TEMP,
  non-undetermined tracker entries that the plan's full-data comparison found absent from the Grype DB.
  The tracker snapshot was taken about 7 hours after the DB's data were collected; that they were added
  in between is an inference, not shown by these two snapshots.
- The 5 rows suppressed by Grype are one CVE, CVE-2023-45853 in `zlib` (one per image), tracker `open`
  with `nodsa`; Grype's matcher hides it (it appears only with `GRYPE_INCLUDE_MATCHER_SUPPRESSIONS=true`).
- The 23,635 kernel-header skips are in `php:8.3-cli-bookworm`, which installs `linux-libc-dev`: our
  raw count before any version check, one component times every bookworm entry of source `linux`,
  under the registered emulation of Grype's default kernel-header rule. Grype itself lists 2,451 such
  matches in `ignoredMatches` for this image (those that also satisfy the version constraint).
  (Wording corrected 2026-12-16 after Codex's results review; numbers unchanged.)
- The end-of-life pairing registered in advance (wont-fix ours, not-fixed Grype) did not occur on
  these images.
