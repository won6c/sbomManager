# External-binary pilot: Debian-built archives

Pre-registered: plan_pilot_v2.md + amendment 1, Codex-reviewed; truth, adjudications, version table, scorer and
input hashes (FREEZE.json) were committed before the scan. binsbom DB = the in-sample corpus only (Alpine musl,
gcc 13 / clang 17); no Debian build was fingerprinted. Supported claim: *given our CVE metadata*, how binsbom's
library / version / function identification transfers to Debian-built archives for these callers. The release-day
set is a challenge set chosen to contain unfixed CVEs: its rates are challenge-set sensitivity, not population recall.

Rates: pooled n/d [95% CI] and mean over archive builds [95% CI]; intervals resample archive builds (2000 draws).

Release-day archives identical to the final ones, dropped as duplicate archive builds: ['json-c']

Scrubbed observations dropped because binsbom's matched functions changed vs stripped: 0


## Variant: stripped (116 binaries)

### Headline rates

| measure | tool | pooled | mean over archive builds | archive builds |
|---|---|---|---|---|
| target library detected | binsbom | 88/108 = 0.81 [0.69, 0.93] | 0.79 [0.66, 0.91] | 29 |
| target library detected | cve-bin-tool 3.4 checkers + same ranges | 52/108 = 0.48 [0.31, 0.64] | 0.47 [0.31, 0.64] | 29 |
| alert on Affected (challenge-set sensitivity) | binsbom | 37/38 = 0.97 [0.83, 1.00] | 0.93 [0.80, 1.00] | 5 |
| alert on Affected (challenge-set sensitivity) | cve-bin-tool 3.4 checkers + same ranges | 28/38 = 0.74 [0.11, 0.98] | 0.53 [0.13, 0.93] | 5 |
| alert on verified backport-Fixed (false alert) | binsbom | 23/46 = 0.50 [0.30, 0.85] | 0.63 [0.35, 0.90] | 7 |
| alert on verified backport-Fixed (false alert) | cve-bin-tool 3.4 checkers + same ranges | 34/46 = 0.74 [0.27, 0.96] | 0.52 [0.24, 0.86] | 7 |
| alert on Not Present (false alert) | binsbom | 70/183 = 0.38 [0.21, 0.53] | 0.26 [0.15, 0.39] | 23 |
| alert on Not Present (false alert) | cve-bin-tool 3.4 checkers + same ranges | 12/183 = 0.07 [0.03, 0.11] | 0.06 [0.02, 0.12] | 23 |
| alert on Not Affected (false alert) | binsbom | 12/196 = 0.06 [0.02, 0.12] | 0.07 [0.02, 0.13] | 25 |
| alert on Not Affected (false alert) | cve-bin-tool 3.4 checkers + same ranges | 0/196 = 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 25 |

Unknown-truth (binary, CVE) pairs excluded from every alert rate: 56

### Per archive build (binsbom · baseline)

| build | library | binaries | detected | Affected flagged | Fixed flagged | Not Present flagged | Not Affected flagged |
|---|---|---|---|---|---|---|---|
| bullseye | c-ares | 3 | 2 · 0 | - | 2/3 · 0/3 | 3/4 · 0/4 | 1/6 · 0/6 |
| bullseye | expat | 4 | 4 · 4 | - | 8/20 · 20/20 | - | - |
| bullseye | json-c | 3 | 2 · 0 | - | - | 0/2 · 0/2 | 0/7 · 0/7 |
| bullseye | libyaml | 4 | 4 · 4 | - | - | 0/3 · 0/3 | 0/9 · 0/9 |
| bullseye | lz4 | 4 | 1 · 0 | - | - | - | 1/4 · 0/4 |
| bullseye | mbedtls | 4 | 4 · 1 | - | 3/3 · 2/3 | 15/20 · 2/20 | - |
| bullseye | nghttp2 | 4 | 4 · 0 | - | 2/6 · 0/6 | 2/12 · 0/12 | 0/4 · 0/4 |
| bullseye | pcre2 | 4 | 4 · 1 | - | - | 5/12 · 1/12 | 0/5 · 0/5 |
| bullseye | sqlite | 3 | 0 · 3 | - | - | 0/6 · 0/6 | 0/6 · 0/6 |
| bullseye | zlib | 4 | 4 · 4 | - | 6/6 · 6/6 | 1/5 · 2/5 | 0/9 · 0/9 |
| bullseye | zstd | 4 | 4 · 4 | - | - | 0/1 · 0/1 | 0/3 · 0/3 |
| bullseye-release | c-ares | 3 | 2 · 0 | 2/3 · 0/3 | - | 3/4 · 0/4 | 1/6 · 0/6 |
| bullseye-release | expat | 4 | 4 · 4 | 20/20 · 20/20 | - | - | - |
| bullseye-release | mbedtls | 4 | 4 · 1 | 3/3 · 2/3 | - | 15/20 · 2/20 | - |
| bullseye-release | nghttp2 | 4 | 4 · 0 | 6/6 · 0/6 | - | 6/12 · 0/12 | 0/4 · 0/4 |
| bullseye-release | pcre2 | 4 | 4 · 1 | - | - | 5/12 · 1/12 | 0/5 · 0/5 |
| bullseye-release | sqlite | 3 | 0 · 3 | - | - | 0/6 · 0/6 | 0/6 · 0/6 |
| bullseye-release | zlib | 4 | 4 · 4 | 6/6 · 6/6 | - | 1/5 · 2/5 | 0/9 · 0/9 |
| trixie | c-ares | 3 | 3 · 0 | - | - | 0/10 · 0/10 | 3/11 · 0/11 |
| trixie | expat | 4 | 4 · 4 | - | - | - | 0/24 · 0/24 |
| trixie | json-c | 3 | 2 · 0 | - | - | 0/2 · 0/2 | 0/7 · 0/7 |
| trixie | libyaml | 4 | 4 · 4 | - | - | 0/3 · 0/3 | 0/9 · 0/9 |
| trixie | lz4 | 4 | 1 · 0 | - | - | - | 0/8 · 0/8 |
| trixie | mbedtls | 4 | 3 · 0 | - | - | 2/14 · 0/14 | 4/10 · 0/10 |
| trixie | nghttp2 | 4 | 4 · 0 | - | 2/2 · 0/2 | 2/12 · 0/12 | 0/10 · 0/10 |
| trixie | pcre2 | 4 | 4 · 3 | - | - | 10/12 · 2/12 | 2/4 · 0/4 |
| trixie | sqlite | 3 | 0 · 3 | - | 0/6 · 6/6 | - | 0/12 · 0/12 |
| trixie | zlib | 4 | 4 · 4 | - | - | 0/5 · 0/5 | 0/15 · 0/15 |
| trixie | zstd | 4 | 4 · 0 | - | - | 0/1 · 0/1 | 0/3 · 0/3 |

### Library identification over every DB library name (truth = linker map)

Each binary x each DB library name is one decision.

| build | tool | present: reported / decisions | absent: falsely reported / decisions | binaries with a false report / binaries |
|---|---|---|---|---|
| bullseye-release | binsbom | 22/26 | 0/286 | 0/26 |
| bullseye-release | cve-bin-tool | 13/26 | 0/286 | 0/26 |
| bullseye | binsbom | 33/41 | 0/463 | 0/42 |
| bullseye | cve-bin-tool | 21/41 | 0/463 | 0/42 |
| trixie | binsbom | 34/42 | 0/534 | 0/48 |
| trixie | cve-bin-tool | 19/42 | 0/534 | 0/48 |

Negatives (no DB library in the map; hard negatives link similar libraries outside the DB):

| binary | libraries in map | binsbom | cve-bin-tool |
|---|---|---|---|
| bullseye/hello | - | - | - |
| trixie/hello | - | - | - |
| trixie/brotli_app | - | - | - |
| trixie/libxml2_app | zlib | zlib | zlib |
| trixie/bearssl_app | - | - | - |
| trixie/jansson_app | - | - | - |
| trixie/lzo2_app | - | - | - |
| trixie/lmdb_app | - | - | - |

### Version of the target library (every target binary is in the denominator)

| tool | truth version in DB? | binaries | not detected | detected, no version | set contains truth | singleton = truth | wrong set | mean set size (when given) |
|---|---|---|---|---|---|---|---|---|
| binsbom | in DB | 35 | 7 | 0 | 28 | 27 | 0 | 1.1 |
| binsbom | not in DB | 73 | 13 | 0 | 0 | 0 | 60 | 2.0 |
| cve-bin-tool | in DB | 35 | 15 | 0 | 20 | 20 | 0 | 1.0 |
| cve-bin-tool | not in DB | 73 | 41 | 0 | 30 | 30 | 2 | 1.0 |

binsbom identification method for detected target libraries: {'data': 70, 'fingerprint': 18}

### Function evidence (binsbom verdict reason vs fix-function truth, all labels incl. Fixed)

says linked = code_present; says absent = code_not_present / requires_configuration; abstains = version_only
or no verdict (no candidate version in the CVE range, or library not detected).

| build | truth | says linked | says absent | abstains |
|---|---|---|---|---|
| bullseye-release | linked | 0 | 0 | 92 |
| bullseye-release | absent | 0 | 3 | 56 |
| bullseye | linked | 0 | 0 | 119 |
| bullseye | absent | 0 | 1 | 64 |
| trixie | linked | 0 | 0 | 125 |
| trixie | absent | 0 | 0 | 59 |

### Backport pairs (same upstream version and caller; release-day Affected vs final verified Fixed)

| library | caller | CVE | binsbom release-day | binsbom final | baseline release-day | baseline final |
|---|---|---|---|---|---|---|
| c-ares | parse_reply | CVE-2023-31130 | quiet (none/no verdict) | quiet (none/no verdict) | quiet | quiet |
| c-ares | resolve_async | CVE-2023-31130 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| c-ares | sortlist_cfg | CVE-2023-31130 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| expat | ns_dtd | CVE-2022-23852 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | ns_dtd | CVE-2022-25236 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | ns_dtd | CVE-2022-43680 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | ns_dtd | CVE-2024-45490 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | FLAG | FLAG |
| expat | ns_dtd | CVE-2024-50602 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | FLAG | FLAG |
| expat | sax_count | CVE-2022-23852 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | sax_count | CVE-2022-25236 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | sax_count | CVE-2022-43680 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | sax_count | CVE-2024-45490 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | FLAG | FLAG |
| expat | sax_count | CVE-2024-50602 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | FLAG | FLAG |
| expat | stream_suspend | CVE-2022-23852 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | stream_suspend | CVE-2022-25236 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | stream_suspend | CVE-2022-43680 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | stream_suspend | CVE-2024-45490 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | FLAG | FLAG |
| expat | stream_suspend | CVE-2024-50602 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | FLAG | FLAG |
| expat | upstream_elements | CVE-2022-23852 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | upstream_elements | CVE-2022-25236 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | upstream_elements | CVE-2022-43680 | FLAG (uncertain/version_only) | quiet (none/no verdict) | FLAG | FLAG |
| expat | upstream_elements | CVE-2024-45490 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | FLAG | FLAG |
| expat | upstream_elements | CVE-2024-50602 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | FLAG | FLAG |
| mbedtls | csr_writer | CVE-2022-46392 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| mbedtls | tls_client | CVE-2021-43666 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | FLAG | FLAG |
| mbedtls | tls_client | CVE-2022-46392 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | FLAG | FLAG |
| nghttp2 | h2_reqgen | CVE-2023-44487 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| nghttp2 | h2_reqgen | CVE-2024-28182 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| nghttp2 | h2_reqgen | CVE-2026-27135 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| nghttp2 | h2_server | CVE-2023-44487 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| nghttp2 | h2_server | CVE-2024-28182 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| nghttp2 | h2_server | CVE-2026-27135 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| zlib | deflate_only | CVE-2018-25032 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | FLAG | FLAG |
| zlib | gzip_header | CVE-2018-25032 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | FLAG | FLAG |
| zlib | gzip_header | CVE-2022-37434 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | FLAG | FLAG |
| zlib | inflate_only | CVE-2022-37434 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | FLAG | FLAG |
| zlib | upstream_minigzip | CVE-2018-25032 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | FLAG | FLAG |
| zlib | upstream_minigzip | CVE-2022-37434 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | FLAG | FLAG |

Pairs: 38; binsbom flags release-day and stays quiet on final (distinguishes the backport): 16


## Variant: scrubbed (108 binaries)

### Headline rates

| measure | tool | pooled | mean over archive builds | archive builds |
|---|---|---|---|---|
| target library detected | binsbom | 88/108 = 0.81 [0.69, 0.93] | 0.79 [0.66, 0.91] | 29 |
| target library detected | cve-bin-tool 3.4 checkers + same ranges | 31/108 = 0.29 [0.14, 0.45] | 0.29 [0.14, 0.47] | 29 |
| alert on Affected (challenge-set sensitivity) | binsbom | 37/38 = 0.97 [0.83, 1.00] | 0.93 [0.80, 1.00] | 5 |
| alert on Affected (challenge-set sensitivity) | cve-bin-tool 3.4 checkers + same ranges | 0/38 = 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 5 |
| alert on verified backport-Fixed (false alert) | binsbom | 23/46 = 0.50 [0.30, 0.85] | 0.63 [0.35, 0.90] | 7 |
| alert on verified backport-Fixed (false alert) | cve-bin-tool 3.4 checkers + same ranges | 6/46 = 0.13 [0.00, 0.50] | 0.14 [0.00, 0.43] | 7 |
| alert on Not Present (false alert) | binsbom | 77/183 = 0.42 [0.27, 0.56] | 0.34 [0.20, 0.48] | 23 |
| alert on Not Present (false alert) | cve-bin-tool 3.4 checkers + same ranges | 0/183 = 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 23 |
| alert on Not Affected (false alert) | binsbom | 12/196 = 0.06 [0.02, 0.12] | 0.07 [0.02, 0.13] | 25 |
| alert on Not Affected (false alert) | cve-bin-tool 3.4 checkers + same ranges | 0/196 = 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 25 |

Unknown-truth (binary, CVE) pairs excluded from every alert rate: 56

### Per archive build (binsbom · baseline)

| build | library | binaries | detected | Affected flagged | Fixed flagged | Not Present flagged | Not Affected flagged |
|---|---|---|---|---|---|---|---|
| bullseye | c-ares | 3 | 2 · 0 | - | 2/3 · 0/3 | 3/4 · 0/4 | 1/6 · 0/6 |
| bullseye | expat | 4 | 4 · 4 | - | 8/20 · 0/20 | - | - |
| bullseye | json-c | 3 | 2 · 0 | - | - | 0/2 · 0/2 | 0/7 · 0/7 |
| bullseye | libyaml | 4 | 4 · 0 | - | - | 3/3 · 0/3 | 0/9 · 0/9 |
| bullseye | lz4 | 4 | 1 · 0 | - | - | - | 1/4 · 0/4 |
| bullseye | mbedtls | 4 | 4 · 0 | - | 3/3 · 0/3 | 15/20 · 0/20 | - |
| bullseye | nghttp2 | 4 | 4 · 0 | - | 2/6 · 0/6 | 2/12 · 0/12 | 0/4 · 0/4 |
| bullseye | pcre2 | 4 | 4 · 0 | - | - | 5/12 · 0/12 | 0/5 · 0/5 |
| bullseye | sqlite | 3 | 0 · 3 | - | - | 0/6 · 0/6 | 0/6 · 0/6 |
| bullseye | zlib | 4 | 4 · 4 | - | 6/6 · 0/6 | 3/5 · 0/5 | 0/9 · 0/9 |
| bullseye | zstd | 4 | 4 · 0 | - | - | 0/1 · 0/1 | 0/3 · 0/3 |
| bullseye-release | c-ares | 3 | 2 · 0 | 2/3 · 0/3 | - | 3/4 · 0/4 | 1/6 · 0/6 |
| bullseye-release | expat | 4 | 4 · 4 | 20/20 · 0/20 | - | - | - |
| bullseye-release | mbedtls | 4 | 4 · 0 | 3/3 · 0/3 | - | 15/20 · 0/20 | - |
| bullseye-release | nghttp2 | 4 | 4 · 0 | 6/6 · 0/6 | - | 6/12 · 0/12 | 0/4 · 0/4 |
| bullseye-release | pcre2 | 4 | 4 · 0 | - | - | 5/12 · 0/12 | 0/5 · 0/5 |
| bullseye-release | sqlite | 3 | 0 · 3 | - | - | 0/6 · 0/6 | 0/6 · 0/6 |
| bullseye-release | zlib | 4 | 4 · 4 | 6/6 · 0/6 | - | 3/5 · 0/5 | 0/9 · 0/9 |
| trixie | c-ares | 3 | 3 · 0 | - | - | 0/10 · 0/10 | 3/11 · 0/11 |
| trixie | expat | 4 | 4 · 4 | - | - | - | 0/24 · 0/24 |
| trixie | json-c | 3 | 2 · 0 | - | - | 0/2 · 0/2 | 0/7 · 0/7 |
| trixie | libyaml | 4 | 4 · 0 | - | - | 0/3 · 0/3 | 0/9 · 0/9 |
| trixie | lz4 | 4 | 1 · 0 | - | - | - | 0/8 · 0/8 |
| trixie | mbedtls | 4 | 3 · 0 | - | - | 2/14 · 0/14 | 4/10 · 0/10 |
| trixie | nghttp2 | 4 | 4 · 0 | - | 2/2 · 0/2 | 2/12 · 0/12 | 0/10 · 0/10 |
| trixie | pcre2 | 4 | 4 · 2 | - | - | 10/12 · 0/12 | 2/4 · 0/4 |
| trixie | sqlite | 3 | 0 · 3 | - | 0/6 · 6/6 | - | 0/12 · 0/12 |
| trixie | zlib | 4 | 4 · 0 | - | - | 0/5 · 0/5 | 0/15 · 0/15 |
| trixie | zstd | 4 | 4 · 0 | - | - | 0/1 · 0/1 | 0/3 · 0/3 |

### Library identification over every DB library name (truth = linker map)

Each binary x each DB library name is one decision.

| build | tool | present: reported / decisions | absent: falsely reported / decisions | binaries with a false report / binaries |
|---|---|---|---|---|
| bullseye-release | binsbom | 22/26 | 0/286 | 0/26 |
| bullseye-release | cve-bin-tool | 11/26 | 0/286 | 0/26 |
| bullseye | binsbom | 33/41 | 0/451 | 0/41 |
| bullseye | cve-bin-tool | 11/41 | 0/451 | 0/41 |
| trixie | binsbom | 33/41 | 0/451 | 0/41 |
| trixie | cve-bin-tool | 9/41 | 0/451 | 0/41 |

Negatives (no DB library in the map; hard negatives link similar libraries outside the DB):

| binary | libraries in map | binsbom | cve-bin-tool |
|---|---|---|---|

### Version of the target library (every target binary is in the denominator)

| tool | truth version in DB? | binaries | not detected | detected, no version | set contains truth | singleton = truth | wrong set | mean set size (when given) |
|---|---|---|---|---|---|---|---|---|
| binsbom | in DB | 35 | 7 | 0 | 28 | 23 | 0 | 1.5 |
| binsbom | not in DB | 73 | 13 | 0 | 0 | 0 | 60 | 2.0 |
| cve-bin-tool | in DB | 35 | 27 | 8 | 0 | 0 | 0 | - |
| cve-bin-tool | not in DB | 73 | 50 | 12 | 9 | 9 | 2 | 1.0 |

binsbom identification method for detected target libraries: {'data': 70, 'fingerprint': 18}

### Function evidence (binsbom verdict reason vs fix-function truth, all labels incl. Fixed)

says linked = code_present; says absent = code_not_present / requires_configuration; abstains = version_only
or no verdict (no candidate version in the CVE range, or library not detected).

| build | truth | says linked | says absent | abstains |
|---|---|---|---|---|
| bullseye-release | linked | 0 | 0 | 92 |
| bullseye-release | absent | 0 | 4 | 55 |
| bullseye | linked | 0 | 0 | 119 |
| bullseye | absent | 0 | 2 | 63 |
| trixie | linked | 0 | 0 | 125 |
| trixie | absent | 0 | 1 | 58 |

### Backport pairs (same upstream version and caller; release-day Affected vs final verified Fixed)

| library | caller | CVE | binsbom release-day | binsbom final | baseline release-day | baseline final |
|---|---|---|---|---|---|---|
| c-ares | parse_reply | CVE-2023-31130 | quiet (none/no verdict) | quiet (none/no verdict) | quiet | quiet |
| c-ares | resolve_async | CVE-2023-31130 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| c-ares | sortlist_cfg | CVE-2023-31130 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| expat | ns_dtd | CVE-2022-23852 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | ns_dtd | CVE-2022-25236 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | ns_dtd | CVE-2022-43680 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | ns_dtd | CVE-2024-45490 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | quiet | quiet |
| expat | ns_dtd | CVE-2024-50602 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | quiet | quiet |
| expat | sax_count | CVE-2022-23852 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | sax_count | CVE-2022-25236 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | sax_count | CVE-2022-43680 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | sax_count | CVE-2024-45490 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | quiet | quiet |
| expat | sax_count | CVE-2024-50602 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | quiet | quiet |
| expat | stream_suspend | CVE-2022-23852 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | stream_suspend | CVE-2022-25236 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | stream_suspend | CVE-2022-43680 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | stream_suspend | CVE-2024-45490 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | quiet | quiet |
| expat | stream_suspend | CVE-2024-50602 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | quiet | quiet |
| expat | upstream_elements | CVE-2022-23852 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | upstream_elements | CVE-2022-25236 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | upstream_elements | CVE-2022-43680 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| expat | upstream_elements | CVE-2024-45490 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | quiet | quiet |
| expat | upstream_elements | CVE-2024-50602 | FLAG (affected_unverified/version_only) | FLAG (uncertain/version_only) | quiet | quiet |
| mbedtls | csr_writer | CVE-2022-46392 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| mbedtls | tls_client | CVE-2021-43666 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| mbedtls | tls_client | CVE-2022-46392 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| nghttp2 | h2_reqgen | CVE-2023-44487 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| nghttp2 | h2_reqgen | CVE-2024-28182 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| nghttp2 | h2_reqgen | CVE-2026-27135 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| nghttp2 | h2_server | CVE-2023-44487 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| nghttp2 | h2_server | CVE-2024-28182 | FLAG (uncertain/version_only) | quiet (none/no verdict) | quiet | quiet |
| nghttp2 | h2_server | CVE-2026-27135 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| zlib | deflate_only | CVE-2018-25032 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| zlib | gzip_header | CVE-2018-25032 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| zlib | gzip_header | CVE-2022-37434 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| zlib | inflate_only | CVE-2022-37434 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| zlib | upstream_minigzip | CVE-2018-25032 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |
| zlib | upstream_minigzip | CVE-2022-37434 | FLAG (affected_unverified/version_only) | FLAG (affected_unverified/version_only) | quiet | quiet |

Pairs: 38; binsbom flags release-day and stays quiet on final (distinguishes the backport): 16

