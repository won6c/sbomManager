# Plan: ship engine 5 as the default (rev2, approved 2026-12-23)

**Problem.** The index alone is not enough offline. `decide` corroborates every candidate against its upstream literals
(`literals3`, 166 MB), needs the background table (`df.bin`) and the package map (`Sources.xz`). Today a user must
prepare a cache by hand, or `--fetch` downloads up to 15 source tarballs per file. Publishing `literals3` would mean
redistributing text taken from 21,079 source packages.

**Design: one file of hashes, `openworld-pack` (about 175 MB, xz about 105 MB).** Contents:
1. the string index, now with the holders of common strings too (flagged; ranking and `share` still ignore them);
2. the package-name map (what `Sources.map_token` reads), and which sources failed and why;
3. the background table and the generic-word table;
4. `|V|` data for the small-source ratio rule: per source S and per token t with S in `map_token(t)`, the number of
   literals with df <= 5 that contain neither t nor S's name (case ignored). Those tokens are finite: S's name, every
   binary package name of S, and each with `lib` added or removed. Proposing strings are subtracted at run time.

Corroboration then runs on the file's own strings: held by the candidate (hash lookup), no needle inside, not a proposing
string, df <= D. Weight, matched count, |V| and residue (every suffix of the file's strings of 8 bytes or more, hashed) come out exactly as now. No source text is
shipped, no network is used, and no literal set is decompressed. The pack fixes D = 5; `-D` other than 5 is an error with it.

**Not covered:** Go files (substring search needs the text). With the pack only, a Go file is recorded as `go-needs-source`,
unless a cache or `--fetch` supplies its literals. Candidates outside the pack are `not-indexed`, same fallback.

**Command.** `openworld_presence SRC -o OUT --pack FILE` = engine 5. Without `--pack`, engine 4 as today, and the output says
so (`params.engine`, and one line on stderr). `--engine 5` without a pack is an error. Pipeline: `OPENWORLD_PACK`; CI downloads
the release asset and checks a sha256 kept in `ci/`, as it does for `presence-db`; no pack = `openworld: not assessed`.

**Acceptance (spent files only, no fresh file):**
- 800 spent files (test4, test5), truth present, pack + cache fallback against the literal path: same top-1, status, matched
  count, weight, |V|, abstain reason and residue for every candidate. 0 differences, or it does not ship.
- pack only: number of files whose answer changes, reported (Go and unindexed candidates).
- Time and memory per file, before and after. All tests; the five freeze checks.

**README:** "no DB" is wrong for engine 5: "a table generated from every Debian source, no hand-made list". New numbers with
their condition (same snapshot). User uploads the release asset; Claude prepares file, sha256 and the exact command.

## rev2 (critic: Go-with-fixes)

- |V| counts are stored for "neither the token nor the source name", not for each alone: two separate counts cannot give
  their union. Binary package names are named explicitly as tokens.
- |V| is compared in the acceptance test: an error there might not flip an answer on these 800 files.
- Not taken: stored literal lengths for the residue. Trying every suffix gives the same result, for the winner only.

## Result (2026-12-23): accepted

- 800 spent files, pack with the cache as fallback against the literal sets: **0 files with a difference** in any field;
  no literal set was missing. 544 right (278 on test4, 266 on test5), as measured.
- Pack alone: 527 right; 17 answers change, all Go files that now go unnamed. No wrong name appears.
- Median time per file, Go apart: 0.68 s with literal sets, 0.03 s with the pack. 186 MB (mapped), 104 MB as xz.
- Rebuilding gives the same bytes. The estimate in the plan was 175 / 105 MB.
