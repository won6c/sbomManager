# Plan: open-world identification v4 (presence5)

Date 2026-12-21. Approved direction: docs/review/IMPROVEMENT_PLAN_ko.md items 2–4 bundled into one
round (learner: 「ㄱㄱ」 to order 1 → 6 → 2+3+4). Same procedure as presence3/4. Stop rule: primary CI
contains 0, or no fixable class left.

## 1. Design data (spent): presence4 dev3 + test3, v3 decisions

Of test3's 210 v3 failures (core re-decided, |V| recomputed):
- **Go: 14 files** carry `.go.buildinfo` (the ecosystem table's "Go/Rust 5" counted only `golang-*`
  names). The buildinfo `path` line (e.g. `github.com/zyedidia/micro/cmd/micro`) names the truth for
  12/14 under the token rule of §2.1; most were already candidates and failed corroboration with 0
  matches — Go string data is not NUL-terminated and `.go` sources are not read.
- **Host / runtime named instead of the module: 9 of 14 wrong.** kodi ×2 (exports `ADDON_Create`),
  ocaml ×3 (`caml_startup`), redis for an nginx module (`ngx_modules`), graphicsmagick for a PHP
  extension (`get_module`), rcpp for an R package (`R_init_DESeq2`), pybind11 for a Python module.
- **Small sources:** 53 not-corroborated had the truth as a candidate; a ratio rule for small |V|
  (≥ m matches and ≥ r of |V|) would add ≤ 7 right on test3 with no new wrong (optimistic: spent).
- Rust: 2 files (registry paths name dependencies, not the producer) — not addressed.
- 146 failures carry no runtime/plugin marker (mostly small C programs that never name themselves) —
  not addressed (item 5: no path evidence).

## 2. v4 changes (on `core.py`; engines 2/3 configs unchanged)

### 2.1 Go: proposer `go` (tier 1) + Go literals matched as substrings
- Read `.go.buildinfo` (magic `\xff Go buildinf:`; Go ≥ 1.18 inline-string format; older format → no
  proposal). Take the `path` line. Tokens, in order: last element; the element before `cmd` if
  present; `golang-<host>-<p1>-…-<pj>` for j = all … 2 (host: github.com→github, gitlab.com→gitlab,
  golang.org→golang, else the first label), lower-cased, `.`/`_` → `-`; `golang-<p1>-<p2>`.
- Literal provider: `.go` files (not `_test.go`, not under `vendor/` or `testdata/`): interpreted
  `"…"` (Go escapes) and raw `` `…` `` strings, through `normalise`.
- Matching for Go files only (file has buildinfo): a literal counts if it occurs **as a substring of
  the file's read-only data** (`.rodata` + `.go.buildinfo` excluded) — Go stores string bytes packed
  without terminators. Minimum literal length 10 (vs 8) to limit chance hits. Weight 1/df as usual
  (Go literals are absent from the df table → weight 1). Same V exclusions (token, name, removed).
- Rust is not changed (stated limit).

### 2.2 Host / framework exclusion (fixed table, declared before sampling)
A file that declares it is loaded by a host, or embeds a language runtime, is not produced by that
host/runtime. Evidence is the file's own defined exports (`.dynsym`) or, for OCaml, `caml_startup`:

| evidence | excluded as top-1 |
|---|---|
| `ADDON_Create` | kodi |
| `ngx_modules` | nginx |
| `get_module` + an undefined `zend_*` import | php8.2, php-defaults |
| `obs_module_load` | obs-studio |
| `caml_startup` (any binding) | ocaml |
| a loader self-name (`R_init_X`, `PyInit_X`) whose package is not the framework | rcpp, pybind11, cython |

Excluded candidates are still checked and reported as `unconfirmed`; if no other name is accepted
the file abstains (`host-excluded`). The table is fixed now; it was read off spent errors (disclosed).

### 2.3 Small-|V| ratio acceptance (grid on dev4)
Accept also when |V| ≤ 200, matched ≥ m, matched / |V| ≥ r. Grid: off, (m, r) ∈ {2, 3} × {0.3, 0.5}
→ **5 points**. Objective: max correct (b) on dev4 **among points with dev4 precision (b) ≥ 90%**;
ties: off, then larger m, then larger r. If no point meets the floor, `off`.

## 3. Measurement
- Fresh items 1501–2000 of the same frozen order (items 1–1500 must equal presence2+3+4 manifests);
  dev4 = 1501–1600, test4 = 1601–2000. No source package reused.
- Systems on test4: v3 (presence4 frozen) and v4 (dev4-selected). **Primary:** accuracy(v4 b) −
  accuracy(v3 b), paired bootstrap 95% CI (2,000; seed `presence2-2026-12-21|presence5`).
- Ablations (paired): v4 without §2.1 (Go), v4 without §2.2 (exclusion), v4 without §2.3.
- Co-secondary: precision/coverage (a, b) with CIs. Secondary: Go files right; wrong answers whose
  top-1 is a table host (v3 vs v4); per-ecosystem table (Go now by buildinfo, not name); abstain reasons.
- Harness: one shared, parameterised `evaluations/openworld_round.py` (round config JSON: seed suffix,
  item ranges, prior manifests, systems as `core.Config`s, grid) instead of a 5th copy; presence5 is its
  first user. Frozen via stage-1 + package hashes and a `presence5-frozen` tag after the run.
- Baselines not re-run. Disclosures: designed on presence4 dev3+test3 (spent); exclusion table from
  spent errors; operator sees dev4.

## 4. Known limits (stated in advance)
- Go substring matching can count a literal that happens to occur inside unrelated string data; the
  length floor and the same k/θ test bound but do not remove this.
- Go programs whose Debian source bundles many dependencies may corroborate a dependency's literals
  under the program's own name (the truth is the program's source package either way).
- The exclusion table covers five hosts and three frameworks; other hosts still produce wrong names.

## rev2 (critic Go-with-fixes, 2026-12-21)

### Go corroboration, specified (fixes the uncalibrated θ and the three ambiguities)
- **Background df for Go.** The C df table never contains Go literals (they would all weigh 1, and a
  Go binary's `.rodata` has ~6,300 printable runs ≥ 10 bytes vs ~800 NUL strings). Go literals get
  their own df: df_go(s) = number of **background Go binaries** whose search space (below) contains s
  as a substring. Background = the 42 Go ELF files of the spent presence2/3/4 samples (11 + 16 + 15),
  one per source package; the fresh items share no source package with them (sampling rule). The
  same D = 5 cut (s in > 5 of them is dropped: Go runtime / net/http / encoding strings) and weight
  1/max(df_go, 1); k = 5, θ = 8 unchanged. A Go grid on dev4 is not used: dev4 is expected to hold
  only ~3–4 Go files, too few to select θ.
- **Search space** = the bytes of the `.rodata*` and `.data.rel.ro*` sections (what `string_ranges()`
  already returns); `.go.buildinfo`, `.gopclntab`, `.symtab` are separate sections and not searched.
- **V for a Go file** = the candidate source's Go literals (`.go` files; not `_test.go`, not under
  `vendor/`, `third_party/`, `testdata/`; interpreted strings with all Go escapes, raw strings; rune
  literals skipped), each normalised and **≥ 10 bytes**; then the usual exclusions (token, name,
  removed, df_go > D). C literals of the same source are **not** used for a Go file, and Go literals
  are not used for a non-Go file. Separate cache dir `literals_go/`.
- Gate (secondary, reported, not a selection): Go-file precision on test4; if v4 names a Go file
  wrongly more often than v3 does, that is reported as a regression of §2.1 whatever the primary says.

### Smaller points
- `cmd` rule: for `host/org/cmd/tool` the element before `cmd` is the org; usually unmapped or
  generic-filtered — stated limit.
- Framework exclusion with several loader self-names: excluded only if **every** loader self-name of
  the file maps to the framework's own source; otherwise the framework is excluded.
- Known limits added: Go type-name strings (`*github.com/x/y.T`) of unrelated modules sit in `.rodata`
  and can match a dependency's literals; Debian Go sources vendoring by other layouts are not excluded.
- Cost: substring search over ≤ ~2 MB per Go file × ≤ 10 candidates × |V|; done once with
  `bytes.find` per literal; per-file timeout 120 s → abstain `timeout` (counted, reported).
- Expected size stated in advance: Go 14/400 and the host errors 9/400 on spent test3 — the plausible
  primary gain is a few points; the round can come back with a CI containing 0, which ends the loop.

## rev3 (2026-12-21, before stage 1; from a probe on spent presence4 test3, disclosed)
Probe: v3 190 right / 204 named; first v4 build 200/210. Two design faults found and fixed:
- **Go files name only their build path.** A Go binary links its dependencies statically, so their
  strings are present and a dependency (golang-github-spf13-cobra for gifwrap and xq, gopacket for
  opensnitch) was accepted with more weight than the program. For a Go file only `go-path`
  candidates can be the top-1; other accepted ones are reported; none → abstain `go-dependency-only`.
- **Host table trimmed to kodi and ocaml (+ the three frameworks).** nginx's own module was ruled
  out as nginx (a right answer lost): nginx, php8.2 and obs-studio build their own modules from the
  same source, so those rows are removed. Stated cost: the OCaml compiler's own programs.
- After both: v4 202/209 on the spent probe (ratio off); with ratio (2, 3/10) 209/217. Not evidence;
  test4 decides.
- Ratio rule applies to non-Go files only (Go V is not df-filtered before matching; residue n/a).
- Implementation: `core.Config(exclude, ratio)`, proposer `go`; `gofile.py`, `hosts.py`;
  shared harness `evaluations/openworld_round.py` + `evaluations/presence5/round.json`.
