# presence4 dev3 (selection data, not a result)

100 fresh Debian 12 amd64 ELF files (eligible items 1001–1100 of the frozen order; no source package
overlaps presence2/presence3). Same snapshot, background df and generic table as presence3.
**The v3 setting was chosen on these files, so its numbers here are optimistic by construction.**
v2 runs with presence3's frozen setting and was not tuned here. The confirmatory comparison is test3
(items 1101–1500).

| on dev3 (n = 100) | named (b) | right (b) | precision (b) |
|---|---|---|---|
| v2 (presence3 frozen: G=10, N=10, tie=weight) | 36 | 27 | 75.0% |
| **v3, selected** (tie=weight, veto=off) | 45 | 38 | 84.4% |
| v3-selfnames (v3 proposals, v1 literal provider) | 41 | 34 | 82.9% |

- All 6 grid points give 38 right with the same precision (dev_grid.json): `tie` and `veto` changed
  no dev3 decision. The frozen tie-break picks tie=weight, veto=off (v2's top-1 behaviour).
- 11 files right under v3 and not under v2; 0 the other way.
- v3's right answers by proposing rule: word 16, loader-r 4, soname 4, banner 3, error-prefix 3,
  loader-haskell 2, loader-perl 2, loader-python 2, loader-ruby 1, copyright 1.
- v3's 7 wrong answers: cython (brian), gsoap (r-other-x4r), hdf5 (unifrac-tools), pari (cypari2),
  neuron (nrn-mod2c), binutils (binutils-bpf), websocketpp (obs-studio) — a framework or the
  upstream a fork is built from.
- v3 abstains: not-corroborated 25, no-proposal 15, unmapped 14, no-strings 1.
