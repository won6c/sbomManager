# presence5 dev4 (selection data, not a result)

100 fresh Debian 12 amd64 ELF files (eligible items 1501–1600 of the frozen order; no source package
overlaps an earlier sample). **The v4 ratio point was chosen on these files, so v4's numbers here are
optimistic by construction.** v3 runs with presence4's frozen setting. The comparison that counts is
test4 (items 1601–2000).

| on dev4 (n = 100) | named (b) | right (b) | precision (b) |
|---|---|---|---|
| v3 | 51 | 46 | 90.2% |
| v4, ratio off (= v4_noratio) | 53 | 49 | 92.5% |
| **v4, (m, r) = (2, 3/10), selected** | 58 | 54 | 93.1% |
| v4, (2, 1/2) | 56 | 52 | 92.9% |
| v4, (3, 3/10) | 57 | 53 | 93.0% |
| v4, (3, 1/2) | 55 | 51 | 92.7% |
| v4_nogo, at the selected point | 55 | 51 | 92.7% |
| v4_noex, at the selected point | 58 | 53 | 91.4% |

- Every point meets the 90% precision floor; the selected one has the most right answers.
- Right under v4 and not v3: 8 (haskell-nonce, haskell-iso8601-time, haskell-memoize, minisat+, hugo,
  golang-github-smallstep-truststore, golang-github-rubenv-sql-migrate, r-cran-tm). The other way: 0.
- v4's 4 wrong answers name a related upstream: gdal (pgsql-ogr-fdw), cdparanoia (libcdio-paranoia),
  juce (osmid), glslang (vulkan-validationlayers).
- v4 abstains: not-corroborated 23, unmapped 12, no-proposal 7.
- These numbers are from the re-run after amendment 2. Against the first run one decision in 900
  changed: hugo under `off`, from timeout to right. The selected point is the same.
