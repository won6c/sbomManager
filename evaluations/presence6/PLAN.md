# Plan: find candidates by content (presence6) — DRAFT, not approved

Date 2026-12-22. Nothing here is built. No fresh file is opened before approval.

## 1. Why (spent data: presence5 test4, engine 4)

170 of 400 files got no right answer. For each, the true source was put in as a candidate by hand:

| | files | the unchanged acceptance test passes |
|---|---|---|
| true source never proposed | 135 | **94** (93 outweigh every accepted rival) |
| proposed and rejected | 35 | 1 |

The acceptance test is mostly fine; the proposal step is the limit. It needs the file to name its package, and
`usbhid-dump` never says "usbutils". The ceiling from better candidates alone is 230 + 93 = 323 of 400
(80.75%); a real index will get less. The file's base name would propose only 22 of the 94.

Not worth a change: the other 41 never-proposed files (28 have fewer than 20 strings) and most of the 35
rejected ones (0–3 matches).

## 2. What others do

BAT (2011) looks up a binary's strings in a DB of source literals, each weighted down by how many packages
hold it. OSSPolice (2017) indexes strings and exported names of ~60K C/C++ versions. Black Duck BDBA
matches file fingerprints against a component DB. Syft and Trivy do not do this; cve-bin-tool and Syft's
classifiers use hand-written rules per product. The idea is known; what would be ours is the acceptance
test after it and a measured false-naming rate.

## 3. What we would do

1. **Index.** Literals (lexer3 + Go) of the `.orig` of every bookworm main source that ships a file in a
   binary or library directory: 21,661 sources, 57 GB to download as a stream (41 GB without the 32 over
   200 MB). **All folds**, not only the test fold: an index of the test fold alone would remove rivals and
   flatter the result. Stored as 8-byte keys → source ids; archives are deleted as they are read.
2. **Proposer `index`.** Score = Σ 1/(number of sources holding the string) over the file's strings held by at
   most 20 sources. Top 5 are added after the present 10 candidates, displacing none.
3. **Stricter acceptance for index candidates.** Today the strings that proposed a name never confirm it.
   An index breaks that: it picks the best of 21,661 sources on the same strings that then confirm it.
   So an index candidate also needs a margin over the next source. Grid on dev5: θ ∈ {8, 12, 16} ×
   margin ∈ {1.5, 2, 3}, precision floor 93%.
4. A candidate accepted today keeps today's rules, so engine 4's answers change only where an index
   candidate outweighs them.

## 4. Order, with a stop before any fresh file

- **Pilot:** 300 random sources, to measure time, index size and disk growth. Stop if the full build does not fit.
- **Build, then probe on spent test3 + test4.** Stop here if the gain is under +5 points or precision
  falls under 93%.
- Plan review, stage-1 freeze, fresh items 2001–2500 of the same order (dev5 100, test5 400; about 1,290
  eligible items should remain), then the presence5 procedure. Primary: engine 5 − engine 4, paired.
- **Absent-truth test (co-primary for safety):** the same files with their true source removed from the index
  and from the package map. Every name given is then wrong. This is the vendor-firmware case, where the
  producer is often not in Debian, and no round so far has measured it.

## 5. Costs and limits

- It is no longer "no DB": it is an index generated from a distribution, not hand-written, and it must be
  rebuilt per snapshot. README wording changes with it. Names were already limited to Debian sources.
- Sources that bundle others (browsers, game engines) and forks share strings; the margin turns many of
  those into abstentions.
- Disk: 11 GB free on C:. The 57 GB is streamed, but the WSL disk file can still grow. Compact first.
- OCaml, Fortran, Pascal and Ada sources stay unread.

## rev2 (critic: Go-with-fixes, 2026-12-22)

- **80.75% is a ceiling on gains only.** 21,661 sources also bring new rivals for the 230 files that are right
  today. The spent-data probe reports gains and losses separately; the +5 stop applies to the net.
- **The margin is not enough by itself** against a name picked and confirmed on the same strings. The
  absent-truth test is what validates it, so neither is optional.
- **Absent-truth test, defined.** All test5 files, engines 4 and 5. Removed for each file: its true source and
  every source with the same name once a trailing version is cut (postgresql-13/-15). Any name given counts
  as false, related projects included; the names are listed so a reader can judge.
- **Baseline, measured on spent test4:** engine 4 names 39 of 400 (9.75%) with the truth absent and abstains on
  the rest. Most of the 39 are a library the file contains or wraps, or a fork's origin (r-cran-yaml → libyaml,
  python-zstd → libzstd, slashem → nethack, xpdf → poppler). 7 candidate lookups were not cached and
  counted as unavailable, so the true figure may be slightly higher.
- **Decision rule.** Engine 5 becomes the default only if the primary CI is above 0 **and** its absent-truth
  rate on test5 is at most 15%. The same 15% limit applies to the spent-data probe before any fresh file.
- Fixed by design, not tuned: at most 20 sources per string, 5 index candidates.
- The grid has 9 points on 100 files, more than presence5's 5: dev5 numbers are optimistic by more.
- Size: at most ~48M string–source pairs (21,661 × the cached mean of 2,215), under 600 MB at 12 bytes
  before common strings are dropped; the cached sources lean to compiled code, so probably less.
- If the pilot projects more than 8 GB of disk growth: leave out the 32 sources over 200 MB (−16 GB of
  download), then move the work directory off C:.
- **Time limit:** the application is due 2027-01-09. If the index is not built and probed by 2026-12-30, the round is
  dropped and engine 4 stays.

## Pilot (2026-12-22, 300 random sources)

299 built, 1 over 200 MB left out, 0 failed: 516 MB downloaded, 151 s with 8 processes, mean 769 literals per
source (111 sources have none). Projected full build: about 2 h; keys 0.13 GB, literals 0.2 GB. Host disk use
changed by 2 MB. It fits, so the full build runs with the 32 sources over 200 MB left out and tarballs
kept in memory.

Change to section 3: the index holds lexer3 literals only. A Go file's strings are not separated, so they cannot
be looked up one by one, and engine 4 already reads the build path.
