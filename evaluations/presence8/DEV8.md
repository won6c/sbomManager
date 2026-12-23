# Dev result: the contained list is dropped (2026-12-23)

100 files with known content, from the dev third of the `-static` origins (93 with a Debian counterpart, 15 without). Code at tag
`presence8-dev`, numbers in `results/score_dev.json`. In brackets: 95% CI, libraries resampled.

| m | names in the list | right | precision | linked libraries found (of 231) |
|---|---|---|---|---|
| 1.5 | 140 | 79 | 56.4% [43.7, 69.4] | 79 (34.2%) |
| 2 | 124 | 73 | 58.9% [43.9, 72.2] | 73 (31.6%) |
| 3 | 110 | 63 | 57.3% [42.2, 71.3] | 63 (27.3%) |
| engine 5's one name, same files | 63 | 59 | 93.7% [82.8, 100] | 59 (25.5%) |

The plan asked for 90%. No m comes near, so by its rule **the list is not shipped and test 2 is not run**. The `-static` packages of
the test two thirds stay unopened. Nothing was retuned on these files.

What the wrong names at m = 3 look like (read afterwards, no rerun):
- a source that carries a copy, or a binding, named instead of the library: ruby-ncurses, haskell-nettle, paraview (for libxml2), syslog-ng
  (for libcap). Part of this is our own rule: strings with the library's name do not count for the library itself, but do
  count for `haskell-nettle`;
- a sibling that shares code: s6 for s6-rc, dqlite for cowsql, raft for dqlite;
- after the main library is taken away, little is left, and a few leftover strings are enough for an unrelated big source: gretl, ecl,
  festival.

A larger margin does not help. Telling an original from a copy needs evidence beyond shared strings.
