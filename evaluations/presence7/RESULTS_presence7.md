# Results: engine 5 on Alpine (presence7)

One run, 2026-12-23, at tag `presence7-frozen`; freeze checks passed before and after it and before scoring. No timeout, no
failed download, nothing retried, no amendment. One package was skipped (over the size cap). `results/score_test.json`.

## v3.25 (primary)

| | engine 4 | **engine 5** | engine 5, pack alone |
|---|---|---|---|
| A: Debian has the project (300): right | 138 (46.0% [40.3, 51.7]) | **174 (58.0% [52.3, 63.7])** | 172 (57.3%) |
| A: named, precision | 143, 96.5% [93.3, 99.3] | **175, 99.4% [97.8, 100]** | 173, 99.4% |
| B: Debian lacks it (300): given a name | 42 (14.0% [10.3, 18.4]) | **53 (17.7% [13.3, 22.4])** | 52 (17.3%) |

Engine 5 − engine 4 in A: +12.0 points [7.7, 16.4].

**Decision (fixed before the files were drawn):** precision 99.4% >= 90%: met. False names 17.7% <= 15%: **not met** (53,
limit 45). So outside Debian engine 5's names are "similar to" hints, not components. Implemented: only a system
whose os-release says `ID=debian` gets components.

## Build or version?

On the 231 A origins that v3.18 (May 2023, about Debian 12's age) also has, engine 5 is right on 151 there (65.4% [59.3, 71.9]) and
6.1 points less often in v3.25 [2.5, 9.6]: that part is version drift. 65.4% is close to the 66.5% on Debian files, but the two
populations differ, so this does not show that the other compiler and libc cost nothing. B in v3.18: 31 of 153 (20.3%).

## The 53 names in B

All count as false. They are not of one kind (our reading, not a corrected score):
- the same software, or its binding, that Repology files under another project: sipp / sip-tester, heimdall / heimdall-flash,
  chatty / chatty, py3-curl / pycurl, py3-mysqlclient / python-mysqldb, shfmt / golang-mvdan-sh, networkmanager-openconnect /
  network-manager-openconnect;
- forks and other versions: swaylock-effects / swaylock, jellyfin-ffmpeg / ffmpeg, rocksdb7 / rocksdb;
- a library built into the program: jql and koka / mimalloc, lighthouse / jemalloc, inputplumber / libyaml, nickel / tree-sitter;
- plainly misleading: odbc-cpp-wrapper / qgis, edam / 9base, py3-mpi4py / paraview, two cosmic-* programs / renderdoc.

The first group means the 17.7% is partly the truth table's doing. The rule said no relabelling, so the number and the
decision stand. The third group is a real weakness: a statically linked library is reported as the program itself.

## Limits

Distribution builds, x86-64, one file per source package; not vendor firmware. 16 of the 300 A origins have no right source in the
pack. 36 of the 300 B files are Go. The 40 harness-check files are not included.
