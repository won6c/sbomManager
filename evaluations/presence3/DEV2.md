# presence3 dev2 (selection data, not a result)

100 fresh Debian 12 amd64 ELF files (eligible items 501–600 in presence2's frozen order; no source
package overlaps presence2's sample). Same snapshot, background df and v1 code as presence2.
**These are the files the v2 setting was chosen on; the v2 numbers are optimistic by construction.**
v1 runs with its frozen presence2 setting and was not tuned here. The confirmatory comparison is
test2 (items 601–1000), run only after a separate approval.

| on dev2 (n = 100) | named (b) | right (b) | precision (b) |
|---|---|---|---|
| v1 (frozen D=5, k=5, θ=8) | 14 | 13 | 92.9% |
| **v2, selected** (G=10, N=10, tie=weight) | 47 | 42 | 89.4% |
| v2 + path tier (ablation, Debian-favourable) | 52 | 47 | 90.4% |

- All 12 grid points give 40–42 right (dev_grid.json): the choice among them moves little, so the
  selection gap on test2 is expected to be small; it is reported there.
- v2's right answers by proposing rule: word 25, banner 9, soname 7, copyright 1.
- v2's 5 wrong answers are frameworks the program is built with (rcpp ×2, pybind11, pytorch for
  pytorch-vision, latte-dock for plasma-workspace); the `tier` tie rule did not fix them.
- v2 abstains: not-corroborated 22, unmapped 15, no-proposal 13, no-strings 2, no-orig 1.
- 2 files v1 got right, v2 did not (highlight, indent).
- Generic table: 2,760 mapped words from 1,244 background sources; 369 occur in ≥ 10 of them
  (the most common: file, only, input, buffer, info, time).
- Amendment 1 (before any dev2 decision was seen): decompression errors classed as
  `unsupported-format` in the harness for v1 and v2 alike (AMENDMENT_1.json).
