# presence5 results: open-world identification v4 vs v3 (test4)

400 fresh Debian 12 amd64 ELF files (items 1601–2000), one run at tag `presence5-frozen`; the freeze
check passed before and after it and before scoring. No timeouts and no failed downloads.
Same-snapshot condition: upstream originals come from the snapshot the binaries come from.

**Primary: accuracy(v4 b) − accuracy(v3 b) = +8.25 points, 95% CI [+5.75, +11.00].**
Right under both 197, only v4 33, only v3 0, neither 170.

| (b), 95% CI | named | right | accuracy | precision | coverage |
|---|---|---|---|---|---|
| v3 | 210 | 197 | 49.25% [44.50, 54.00] | 93.81% [90.25, 97.02] | 52.50% [47.75, 57.25] |
| **v4** | 241 | 230 | **57.50% [52.75, 62.00]** | 95.44% [92.74, 97.89] | 60.25% [55.50, 64.75] |

| (a) proposal only, 95% CI | accuracy | precision | coverage |
|---|---|---|---|
| v3 | 55.00% [50.25, 59.75] | 68.75% [63.72, 73.54] | 80.00% [76.00, 83.75] |
| v4 | 57.50% [52.75, 62.25] | 71.43% [66.66, 76.42] | 80.50% [76.50, 84.25] |

## What each part adds (paired, given the other parts)

| v4 minus | points | 95% CI |
|---|---|---|
| without the small-V ratio rule | +5.50 | [+3.25, +7.75] |
| without the Go part | +2.50 | [+1.00, +4.25] |
| without the exclusion table | +0.50 | [0.00, +1.25] |

The exclusion table's effect on accuracy is not established (the CI reaches 0). It removed the 3 wrong
answers that named a listed host: 2 became right, 1 became another wrong answer (netcdf).
The ratio rule added 22 right answers and no wrong one. Go files: 10 of 14 right, 0 wrong (v3: 0 of 14).

| right (b) | n | v3 | v4 |
|---|---|---|---|
| Haskell | 35 | 18 | 29 |
| Python | 22 | 9 | 11 |
| Perl | 15 | 6 | 9 |
| Go | 14 | 0 | 10 |
| R | 14 | 8 | 9 |
| Ruby | 4 | 1 | 1 |
| Rust | 1 | 0 | 0 |
| other | 295 | 155 | 161 |

## Errors that remain (v4)

Wrong, 11 (named ← truth): redis ← php-redis, glibc ← libcap2, glibc ← balboa, lzip ← plzip,
nethack ← slashem, mccs ← ocaml-mccs, libreoffice ← lomiri-docviewer-app, http-parser ← ruby-http-parser,
fldigi ← cqrlog, netcdf ← netcdf4-python, gimp ← vmg. Several name the upstream a package wraps or forks.
Abstained, 159: not-corroborated 77, unmapped 39, no-proposal 37, no-orig 3, no-strings 2,
go-dependency-only 1.

## Read with

- 42.5% of the files still get no right answer; a name is given for 60%.
- Results hold for Debian 12 amd64 main in the same snapshot. Other distributions, versions absent from
  the index, and vendor firmware were not measured.
- Amendment 2 (timeout, after dev4 was seen) could favour v4; amendments 1 and 3 are described in their files.
- Accuracy levels are not comparable across rounds (different files); only the paired difference is.
- The stop rule (CI contains 0) is not met.
