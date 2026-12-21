# Plan: open-world identification v3 (presence4) — rev3 (auditor Go-with-fixes applied; Haskell module names added after a dry run on spent dev2)

Date 2026-12-21. Learner's instruction: keep improving until nothing is left to improve; each round
follows the presence3 procedure (design on spent data → reviewed plan → stage-1 freeze → fresh
dev/test → one test run → audited results). Stop rule: a round whose primary CI contains 0, or no
fixable error class left.

## 1. Design data (spent): presence3 dev2 + test2, v2 decisions

test2 by language ecosystem of the truth (v2 b):

| ecosystem | files | right | wrong | abstain |
|---|---|---|---|---|
| Haskell | 31 | 0 | 3 | 28 (unmapped 17, not-corroborated 11) |
| Python ext. | 20 | 3 | 3 | 14 |
| Perl XS | 18 | 0 | 0 | 18 |
| R | 15 | 0 | 8 (all Rcpp) | 7 |
| Ruby ext. | 4 | 1 | 0 | 3 |
| Go / Rust | 7 | 0 | 0 | 7 |
| other | 305 | 146 | 10 | 149 |

- 20 of v2's 24 wrong answers: the truth was never a candidate, so the only accepted name was the
  framework/runtime. 2 more (tini, sash → glibc): truth accepted, lost on weight. 2 more
  (ddrescueview, synapse): truth a candidate with 0 matches.
- 33 of 105 not-corroborated had the truth as a candidate with 0–3 matches; many are Haskell/Go/Ada
  (the lexer reads only C/C++).

## 2. v3 changes (v1/v2 files unchanged)

### 2.1 Loader self-names (`selfname2.py`, tier 1)
The name a loadable module must export for its language runtime to load it, read from `.dynsym`
(defined global symbols; section table required — sectionless files fall back to v2):

| export | runtime convention (upstream) | Debian package naming (convention) |
|---|---|---|
| `R_init_<pkg>` | R package shared object | `r-cran-<pkg>`, `r-bioc-<pkg>` |
| `PyInit_<mod>` | CPython extension | `python-<mod>`, `python3-<mod>`, `<mod>` |
| `Init_<name>` | Ruby C extension | `ruby-<name>` |
| `boot_<A>__<B>` | Perl XS (`A::B`) | `lib<a>-<b>-perl` |
| SONAME `libHS<pkg>-<ver>-<hash>-ghc<v>.so` | GHC shared library | `haskell-<pkg>` |

Tokens go through `Sources.map_token` like every other tier. Names are lower-cased. Token order inside
tier 1: loader exports (R, Python, Ruby, Perl, in that order; the Debian-convention form before a bare
name), then the GHC SONAME, then DT_SONAME tokens. Only complete names of **defined** global/weak
`.dynsym` symbols are matched (never a string scan), which is what keeps `Init_` safe (0 non-Ruby
defined `Init_` exports in test2). `PyInit_` names starting with `_` are private extension modules
(`_openssl`, `_portaudio`) and are skipped.

### 2.2 More source languages for corroboration (`lexer3.py`, v3's literal provider only)
- `.xs` (Perl XS) and `.pyx`/`.pxi`/`.pxd` (Cython) added: `.xs` with the C lexer; Cython with a
  Python-literal lexer ('…', "…", triple quotes; b/r/u prefixes; f-strings skipped).
- `.hs`/`.lhs` (Haskell; GHC stores string literals NUL-terminated): `"…"` with Haskell escapes
  (decimal `\123`, `\x`, `\o`, `\&`, string gaps, ASCII control names), `--` and nested `{- -}`
  comments, character literals only after a non-identifier character. `.chs`/`.hsc` (c2hs/hsc2hs
  inputs) too, and the name in each `module A.B.C` header, because GHC stores every module name as a
  string (rev3, found in a dry run on spent dev2: haskell-bz2's strings are mostly module names).
- Go and Rust are **not** added: their binaries do not NUL-terminate strings, so full-string
  matching cannot work; stated as a limit.
- Separate cache directory (`literals3/`); v2 keeps v1's provider, so the comparison isolates v3.

### 2.3 Top-1 and veto (grid on dev3)
- `tie` ∈ {weight (v2), tier, ratio}; ratio = |matched| / |V| (share of the candidate's distinctive
  literals present: a producer's own source is mostly present, a library linked in only partly).
- `veto` ∈ {off, on}: on = when a tier-1 self-name candidate exists and is not accepted, abstain
  instead of reporting another name (the file declared who it is).
- G = 10, N = 10, D/k/θ = (5, 5, 8) fixed (presence3's grid was flat in G and N). **6 points.**
  Objective: max correct (b) on dev3; ties: `weight`, then `off` (v2's behaviour), then tier, ratio.

## 2.4 Known limits (added)
- `PyInit_` names the module, not the distribution (1 of 8 sampled Python extensions maps).
- `boot_` names the XS module; multi-module distributions miss (2 of 18 Perl files in test2).
- Go/Rust not corroborated (no NUL terminators); GHC stores most but not all literals NUL-terminated.
- ratio is only computed for accepted candidates (|V| ≥ k ≥ 5), so |V| = 0 cannot occur.

## 3. Measurement
- Fresh items: eligible items **1001–1500** of the same frozen order (copy presence3's status.jsonl,
  eligible_count 1500; items 1–1000 must equal presence2+presence3 manifests): dev3 = 1001–1100,
  test3 = 1101–1500. No source package reused.
- Systems on test3: v2 (presence3 frozen G=10, N=10, weight), v3 (dev3-selected). Primary:
  accuracy(v3 b) − accuracy(v2 b), paired bootstrap 95% CI (2,000 reps, presence3's score_paired, seed 'presence2-2026-12-21|presence4').
  Co-secondary precision/coverage; diagnostic dev3 vs test3; **ablation `v3-selfnames`**: v3's
  proposals and top-1 rule at the selected point with v2's (v1's C/C++) literal provider, so
  self-names and lexers are separated (v3-selfnames − v2, v3 − v3-selfnames, both paired); secondary: per-ecosystem table,
  v3 top-1 by rule, abstain reasons. Baselines are not re-run (they found 0–3/400 twice; cost ~1.5 h).
- Disclosures: designed on presence3 dev2+test2 (spent); operator sees dev3.
