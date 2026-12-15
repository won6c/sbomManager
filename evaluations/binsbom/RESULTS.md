# binsbom vs cve-bin-tool: libraries in static ELF

3888 binaries = 12 libraries x 6 versions x 3 toolchains x 3 apps x 2 link modes x 3 variants,
plus 12 negative controls with none of the libraries (busybox, libdeflate, hello, xz, bzip2, OpenSSL).
Libraries: c-ares, expat, json-c, libmodbus, libyaml, lz4, mbedtls, nghttp2, pcre2, sqlite, zlib, zstd. Every library's binaries are also negatives for the other libraries
("other library reported").
Patterns that also occur in background libraries (libgcrypt, nettle, hogweed, libsodium, wolfSSL; disjoint
from the negatives) are marked generic and never identify a library.
Truth: built version + linked functions (`nm` on the unstripped build).
A CVE counts as truly present only when the version is in the NVD range and the
functions the fix touched are linked. FP = flagged but not present; FN = present but not flagged.
"toolchain held out" = fingerprint DB built without the target's compiler/flags.

## Summary

| library | link | variant | tool | detected | version exact | version in set | version wrong | CVE TP | CVE FP | CVE FN | other library reported |
|---|---|---|---|---|---|---|---|---|---|---|---|
| c-ares | all | all | cve-bin-tool 3.4 | 0/324 | 0 | 0 | 0 | 0 | 0 | 693 | 0 |
| c-ares | all | all | binsbom | 324/324 | 278 | 324 | 0 | 693 | 9 | 0 | 0 |
| c-ares | all | all | binsbom, toolchain held out | 159/324 | 63 | 159 | 0 | 375 | 264 | 318 | 0 |
| expat | all | all | cve-bin-tool 3.4 | 324/324 | 144 | 144 | 0 | 360 | 48 | 342 | 0 |
| expat | all | all | binsbom | 324/324 | 324 | 324 | 0 | 702 | 0 | 0 | 0 |
| expat | all | all | binsbom, toolchain held out | 324/324 | 168 | 324 | 0 | 702 | 642 | 0 | 0 |
| json-c | all | all | cve-bin-tool 3.4 | 42/324 | 0 | 0 | 42 | 0 | 0 | 324 | 0 |
| json-c | all | all | binsbom | 270/324 | 270 | 270 | 0 | 270 | 36 | 54 | 0 |
| json-c | all | all | binsbom, toolchain held out | 72/324 | 24 | 48 | 24 | 60 | 0 | 264 | 0 |
| libmodbus | all | all | cve-bin-tool 3.4 | 180/324 | 108 | 108 | 72 | 124 | 228 | 164 | 0 |
| libmodbus | all | all | binsbom | 270/324 | 213 | 270 | 0 | 288 | 192 | 0 | 0 |
| libmodbus | all | all | binsbom, toolchain held out | 240/324 | 150 | 228 | 12 | 240 | 238 | 48 | 0 |
| libyaml | all | all | cve-bin-tool 3.4 | 144/324 | 144 | 144 | 0 | 80 | 40 | 100 | 0 |
| libyaml | all | all | binsbom | 324/324 | 287 | 324 | 0 | 180 | 0 | 0 | 0 |
| libyaml | all | all | binsbom, toolchain held out | 288/324 | 176 | 288 | 0 | 160 | 296 | 20 | 0 |
| lz4 | all | all | cve-bin-tool 3.4 | 0/324 | 0 | 0 | 0 | 0 | 0 | 225 | 0 |
| lz4 | all | all | binsbom | 276/324 | 276 | 276 | 0 | 204 | 3 | 21 | 30 |
| lz4 | all | all | binsbom, toolchain held out | 60/324 | 30 | 60 | 0 | 42 | 24 | 183 | 0 |
| mbedtls | all | all | cve-bin-tool 3.4 | 72/324 | 72 | 72 | 0 | 102 | 66 | 132 | 0 |
| mbedtls | all | all | binsbom | 324/324 | 261 | 324 | 0 | 234 | 0 | 0 | 0 |
| mbedtls | all | all | binsbom, toolchain held out | 216/324 | 133 | 216 | 0 | 234 | 344 | 0 | 0 |
| nghttp2 | all | all | cve-bin-tool 3.4 | 0/324 | 0 | 0 | 0 | 0 | 0 | 522 | 0 |
| nghttp2 | all | all | binsbom | 324/324 | 296 | 324 | 0 | 522 | 297 | 0 | 0 |
| nghttp2 | all | all | binsbom, toolchain held out | 270/324 | 99 | 261 | 9 | 513 | 369 | 9 | 0 |
| pcre2 | all | all | cve-bin-tool 3.4 | 57/324 | 48 | 48 | 9 | 40 | 40 | 140 | 0 |
| pcre2 | all | all | binsbom | 324/324 | 324 | 324 | 0 | 180 | 0 | 0 | 0 |
| pcre2 | all | all | binsbom, toolchain held out | 324/324 | 324 | 324 | 0 | 180 | 360 | 0 | 0 |
| sqlite | all | all | cve-bin-tool 3.4 | 288/324 | 288 | 288 | 0 | 495 | 33 | 0 | 0 |
| sqlite | all | all | binsbom | 324/324 | 294 | 324 | 0 | 495 | 0 | 0 | 0 |
| sqlite | all | all | binsbom, toolchain held out | 0/324 | 0 | 0 | 0 | 0 | 0 | 495 | 0 |
| zlib | all | all | cve-bin-tool 3.4 | 99/324 | 90 | 90 | 0 | 96 | 120 | 147 | 0 |
| zlib | all | all | binsbom | 324/324 | 297 | 324 | 0 | 243 | 0 | 0 | 0 |
| zlib | all | all | binsbom, toolchain held out | 324/324 | 252 | 324 | 0 | 243 | 141 | 0 | 0 |
| zstd | all | all | cve-bin-tool 3.4 | 86/324 | 86 | 86 | 0 | 20 | 12 | 52 | 0 |
| zstd | all | all | binsbom | 324/324 | 324 | 324 | 0 | 72 | 9 | 0 | 144 |
| zstd | all | all | binsbom, toolchain held out | 324/324 | 156 | 324 | 0 | 72 | 48 | 0 | 0 |
| all | all | all | cve-bin-tool 3.4 | 1292/3888 | 980 | 980 | 123 | 1317 | 587 | 2841 | 0 |
| all | all | all | binsbom | 3732/3888 | 3444 | 3732 | 0 | 4083 | 546 | 75 | 174 |
| all | all | all | binsbom, toolchain held out | 2601/3888 | 1575 | 2556 | 45 | 2821 | 2726 | 1337 | 0 |

## By condition

| library | link | variant | tool | detected | version exact | version in set | version wrong | CVE TP | CVE FP | CVE FN | other library reported |
|---|---|---|---|---|---|---|---|---|---|---|---|
| c-ares | default | plain | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 135 | 0 |
| c-ares | default | plain | binsbom | 54/54 | 50 | 54 | 0 | 135 | 0 | 0 | 0 |
| c-ares | default | plain | binsbom, toolchain held out | 29/54 | 13 | 29 | 0 | 67 | 42 | 68 | 0 |
| c-ares | default | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 135 | 0 |
| c-ares | default | scrubbed | binsbom | 54/54 | 48 | 54 | 0 | 135 | 0 | 0 | 0 |
| c-ares | default | scrubbed | binsbom, toolchain held out | 29/54 | 13 | 29 | 0 | 67 | 42 | 68 | 0 |
| c-ares | default | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 135 | 0 |
| c-ares | default | stripped | binsbom | 54/54 | 50 | 54 | 0 | 135 | 0 | 0 | 0 |
| c-ares | default | stripped | binsbom, toolchain held out | 29/54 | 13 | 29 | 0 | 67 | 42 | 68 | 0 |
| c-ares | gc | plain | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 96 | 0 |
| c-ares | gc | plain | binsbom | 54/54 | 44 | 54 | 0 | 96 | 3 | 0 | 0 |
| c-ares | gc | plain | binsbom, toolchain held out | 24/54 | 8 | 24 | 0 | 58 | 46 | 38 | 0 |
| c-ares | gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 96 | 0 |
| c-ares | gc | scrubbed | binsbom | 54/54 | 42 | 54 | 0 | 96 | 3 | 0 | 0 |
| c-ares | gc | scrubbed | binsbom, toolchain held out | 24/54 | 8 | 24 | 0 | 58 | 46 | 38 | 0 |
| c-ares | gc | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 96 | 0 |
| c-ares | gc | stripped | binsbom | 54/54 | 44 | 54 | 0 | 96 | 3 | 0 | 0 |
| c-ares | gc | stripped | binsbom, toolchain held out | 24/54 | 8 | 24 | 0 | 58 | 46 | 38 | 0 |
| expat | default | plain | cve-bin-tool 3.4 | 54/54 | 54 | 54 | 0 | 153 | 0 | 0 | 0 |
| expat | default | plain | binsbom | 54/54 | 54 | 54 | 0 | 153 | 0 | 0 | 0 |
| expat | default | plain | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 153 | 0 | 0 | 0 |
| expat | default | scrubbed | cve-bin-tool 3.4 | 54/54 | 0 | 0 | 0 | 0 | 0 | 153 | 0 |
| expat | default | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 153 | 0 | 0 | 0 |
| expat | default | scrubbed | binsbom, toolchain held out | 54/54 | 6 | 54 | 0 | 153 | 135 | 0 | 0 |
| expat | default | stripped | cve-bin-tool 3.4 | 54/54 | 54 | 54 | 0 | 153 | 0 | 0 | 0 |
| expat | default | stripped | binsbom | 54/54 | 54 | 54 | 0 | 153 | 0 | 0 | 0 |
| expat | default | stripped | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 153 | 0 | 0 | 0 |
| expat | gc | plain | cve-bin-tool 3.4 | 54/54 | 18 | 18 | 0 | 27 | 24 | 54 | 0 |
| expat | gc | plain | binsbom | 54/54 | 54 | 54 | 0 | 81 | 0 | 0 | 0 |
| expat | gc | plain | binsbom, toolchain held out | 54/54 | 24 | 54 | 0 | 81 | 150 | 0 | 0 |
| expat | gc | scrubbed | cve-bin-tool 3.4 | 54/54 | 0 | 0 | 0 | 0 | 0 | 81 | 0 |
| expat | gc | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 81 | 0 | 0 | 0 |
| expat | gc | scrubbed | binsbom, toolchain held out | 54/54 | 6 | 54 | 0 | 81 | 207 | 0 | 0 |
| expat | gc | stripped | cve-bin-tool 3.4 | 54/54 | 18 | 18 | 0 | 27 | 24 | 54 | 0 |
| expat | gc | stripped | binsbom | 54/54 | 54 | 54 | 0 | 81 | 0 | 0 | 0 |
| expat | gc | stripped | binsbom, toolchain held out | 54/54 | 24 | 54 | 0 | 81 | 150 | 0 | 0 |
| json-c | default | plain | cve-bin-tool 3.4 | 28/54 | 0 | 0 | 28 | 0 | 0 | 60 | 0 |
| json-c | default | plain | binsbom | 48/54 | 48 | 48 | 0 | 54 | 6 | 6 | 0 |
| json-c | default | plain | binsbom, toolchain held out | 24/54 | 8 | 16 | 8 | 20 | 0 | 40 | 0 |
| json-c | default | scrubbed | cve-bin-tool 3.4 | 3/54 | 0 | 0 | 3 | 0 | 0 | 60 | 0 |
| json-c | default | scrubbed | binsbom | 48/54 | 48 | 48 | 0 | 54 | 6 | 6 | 0 |
| json-c | default | scrubbed | binsbom, toolchain held out | 24/54 | 8 | 16 | 8 | 20 | 0 | 40 | 0 |
| json-c | default | stripped | cve-bin-tool 3.4 | 3/54 | 0 | 0 | 3 | 0 | 0 | 60 | 0 |
| json-c | default | stripped | binsbom | 48/54 | 48 | 48 | 0 | 54 | 6 | 6 | 0 |
| json-c | default | stripped | binsbom, toolchain held out | 24/54 | 8 | 16 | 8 | 20 | 0 | 40 | 0 |
| json-c | gc | plain | cve-bin-tool 3.4 | 8/54 | 0 | 0 | 8 | 0 | 0 | 48 | 0 |
| json-c | gc | plain | binsbom | 42/54 | 42 | 42 | 0 | 36 | 6 | 12 | 0 |
| json-c | gc | plain | binsbom, toolchain held out | 0/54 | 0 | 0 | 0 | 0 | 0 | 48 | 0 |
| json-c | gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 48 | 0 |
| json-c | gc | scrubbed | binsbom | 42/54 | 42 | 42 | 0 | 36 | 6 | 12 | 0 |
| json-c | gc | scrubbed | binsbom, toolchain held out | 0/54 | 0 | 0 | 0 | 0 | 0 | 48 | 0 |
| json-c | gc | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 48 | 0 |
| json-c | gc | stripped | binsbom | 42/54 | 42 | 42 | 0 | 36 | 6 | 12 | 0 |
| json-c | gc | stripped | binsbom, toolchain held out | 0/54 | 0 | 0 | 0 | 0 | 0 | 48 | 0 |
| libmodbus | default | plain | cve-bin-tool 3.4 | 54/54 | 36 | 36 | 18 | 45 | 54 | 27 | 0 |
| libmodbus | default | plain | binsbom | 54/54 | 54 | 54 | 0 | 72 | 0 | 0 | 0 |
| libmodbus | default | plain | binsbom, toolchain held out | 54/54 | 44 | 54 | 0 | 72 | 30 | 0 | 0 |
| libmodbus | default | scrubbed | cve-bin-tool 3.4 | 18/54 | 0 | 0 | 18 | 0 | 54 | 72 | 0 |
| libmodbus | default | scrubbed | binsbom | 54/54 | 27 | 54 | 0 | 72 | 144 | 0 | 0 |
| libmodbus | default | scrubbed | binsbom, toolchain held out | 34/54 | 12 | 24 | 10 | 32 | 34 | 40 | 0 |
| libmodbus | default | stripped | cve-bin-tool 3.4 | 54/54 | 36 | 36 | 18 | 45 | 54 | 27 | 0 |
| libmodbus | default | stripped | binsbom | 54/54 | 54 | 54 | 0 | 72 | 0 | 0 | 0 |
| libmodbus | default | stripped | binsbom, toolchain held out | 54/54 | 44 | 54 | 0 | 72 | 30 | 0 | 0 |
| libmodbus | gc | plain | cve-bin-tool 3.4 | 24/54 | 18 | 18 | 6 | 17 | 24 | 7 | 0 |
| libmodbus | gc | plain | binsbom | 36/54 | 30 | 36 | 0 | 24 | 0 | 0 | 0 |
| libmodbus | gc | plain | binsbom, toolchain held out | 36/54 | 22 | 36 | 0 | 24 | 50 | 0 | 0 |
| libmodbus | gc | scrubbed | cve-bin-tool 3.4 | 6/54 | 0 | 0 | 6 | 0 | 18 | 24 | 0 |
| libmodbus | gc | scrubbed | binsbom | 36/54 | 18 | 36 | 0 | 24 | 48 | 0 | 0 |
| libmodbus | gc | scrubbed | binsbom, toolchain held out | 26/54 | 6 | 24 | 2 | 16 | 44 | 8 | 0 |
| libmodbus | gc | stripped | cve-bin-tool 3.4 | 24/54 | 18 | 18 | 6 | 17 | 24 | 7 | 0 |
| libmodbus | gc | stripped | binsbom | 36/54 | 30 | 36 | 0 | 24 | 0 | 0 | 0 |
| libmodbus | gc | stripped | binsbom, toolchain held out | 36/54 | 22 | 36 | 0 | 24 | 50 | 0 | 0 |
| libyaml | default | plain | cve-bin-tool 3.4 | 54/54 | 54 | 54 | 0 | 30 | 15 | 0 | 0 |
| libyaml | default | plain | binsbom | 54/54 | 54 | 54 | 0 | 30 | 0 | 0 | 0 |
| libyaml | default | plain | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 30 | 15 | 0 | 0 |
| libyaml | default | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 30 | 0 |
| libyaml | default | scrubbed | binsbom | 54/54 | 45 | 54 | 0 | 30 | 0 | 0 | 0 |
| libyaml | default | scrubbed | binsbom, toolchain held out | 36/54 | 8 | 36 | 0 | 20 | 64 | 10 | 0 |
| libyaml | default | stripped | cve-bin-tool 3.4 | 54/54 | 54 | 54 | 0 | 30 | 15 | 0 | 0 |
| libyaml | default | stripped | binsbom | 54/54 | 54 | 54 | 0 | 30 | 0 | 0 | 0 |
| libyaml | default | stripped | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 30 | 15 | 0 | 0 |
| libyaml | gc | plain | cve-bin-tool 3.4 | 18/54 | 18 | 18 | 0 | 10 | 5 | 20 | 0 |
| libyaml | gc | plain | binsbom | 54/54 | 46 | 54 | 0 | 30 | 0 | 0 | 0 |
| libyaml | gc | plain | binsbom, toolchain held out | 54/54 | 26 | 54 | 0 | 30 | 69 | 0 | 0 |
| libyaml | gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 30 | 0 |
| libyaml | gc | scrubbed | binsbom | 54/54 | 42 | 54 | 0 | 30 | 0 | 0 | 0 |
| libyaml | gc | scrubbed | binsbom, toolchain held out | 36/54 | 8 | 36 | 0 | 20 | 64 | 10 | 0 |
| libyaml | gc | stripped | cve-bin-tool 3.4 | 18/54 | 18 | 18 | 0 | 10 | 5 | 20 | 0 |
| libyaml | gc | stripped | binsbom | 54/54 | 46 | 54 | 0 | 30 | 0 | 0 | 0 |
| libyaml | gc | stripped | binsbom, toolchain held out | 54/54 | 26 | 54 | 0 | 30 | 69 | 0 | 0 |
| lz4 | default | plain | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 45 | 0 |
| lz4 | default | plain | binsbom | 54/54 | 54 | 54 | 0 | 45 | 1 | 0 | 6 |
| lz4 | default | plain | binsbom, toolchain held out | 10/54 | 5 | 10 | 0 | 7 | 4 | 38 | 0 |
| lz4 | default | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 45 | 0 |
| lz4 | default | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 45 | 1 | 0 | 6 |
| lz4 | default | scrubbed | binsbom, toolchain held out | 10/54 | 5 | 10 | 0 | 7 | 4 | 38 | 0 |
| lz4 | default | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 45 | 0 |
| lz4 | default | stripped | binsbom | 54/54 | 54 | 54 | 0 | 45 | 1 | 0 | 6 |
| lz4 | default | stripped | binsbom, toolchain held out | 10/54 | 5 | 10 | 0 | 7 | 4 | 38 | 0 |
| lz4 | gc | plain | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 30 | 0 |
| lz4 | gc | plain | binsbom | 38/54 | 38 | 38 | 0 | 23 | 0 | 7 | 4 |
| lz4 | gc | plain | binsbom, toolchain held out | 10/54 | 5 | 10 | 0 | 7 | 4 | 23 | 0 |
| lz4 | gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 30 | 0 |
| lz4 | gc | scrubbed | binsbom | 38/54 | 38 | 38 | 0 | 23 | 0 | 7 | 4 |
| lz4 | gc | scrubbed | binsbom, toolchain held out | 10/54 | 5 | 10 | 0 | 7 | 4 | 23 | 0 |
| lz4 | gc | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 30 | 0 |
| lz4 | gc | stripped | binsbom | 38/54 | 38 | 38 | 0 | 23 | 0 | 7 | 4 |
| lz4 | gc | stripped | binsbom, toolchain held out | 10/54 | 5 | 10 | 0 | 7 | 4 | 23 | 0 |
| mbedtls | default | plain | cve-bin-tool 3.4 | 18/54 | 18 | 18 | 0 | 27 | 15 | 15 | 0 |
| mbedtls | default | plain | binsbom | 54/54 | 44 | 54 | 0 | 42 | 0 | 0 | 0 |
| mbedtls | default | plain | binsbom, toolchain held out | 36/54 | 25 | 36 | 0 | 42 | 51 | 0 | 0 |
| mbedtls | default | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 42 | 0 |
| mbedtls | default | scrubbed | binsbom | 54/54 | 44 | 54 | 0 | 42 | 0 | 0 | 0 |
| mbedtls | default | scrubbed | binsbom, toolchain held out | 36/54 | 20 | 36 | 0 | 42 | 54 | 0 | 0 |
| mbedtls | default | stripped | cve-bin-tool 3.4 | 18/54 | 18 | 18 | 0 | 27 | 15 | 15 | 0 |
| mbedtls | default | stripped | binsbom | 54/54 | 44 | 54 | 0 | 42 | 0 | 0 | 0 |
| mbedtls | default | stripped | binsbom, toolchain held out | 36/54 | 25 | 36 | 0 | 42 | 51 | 0 | 0 |
| mbedtls | gc | plain | cve-bin-tool 3.4 | 18/54 | 18 | 18 | 0 | 24 | 18 | 12 | 0 |
| mbedtls | gc | plain | binsbom | 54/54 | 43 | 54 | 0 | 36 | 0 | 0 | 0 |
| mbedtls | gc | plain | binsbom, toolchain held out | 36/54 | 23 | 36 | 0 | 36 | 61 | 0 | 0 |
| mbedtls | gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 36 | 0 |
| mbedtls | gc | scrubbed | binsbom | 54/54 | 43 | 54 | 0 | 36 | 0 | 0 | 0 |
| mbedtls | gc | scrubbed | binsbom, toolchain held out | 36/54 | 17 | 36 | 0 | 36 | 66 | 0 | 0 |
| mbedtls | gc | stripped | cve-bin-tool 3.4 | 18/54 | 18 | 18 | 0 | 24 | 18 | 12 | 0 |
| mbedtls | gc | stripped | binsbom | 54/54 | 43 | 54 | 0 | 36 | 0 | 0 | 0 |
| mbedtls | gc | stripped | binsbom, toolchain held out | 36/54 | 23 | 36 | 0 | 36 | 61 | 0 | 0 |
| nghttp2 | default | plain | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 108 | 0 |
| nghttp2 | default | plain | binsbom | 54/54 | 50 | 54 | 0 | 108 | 33 | 0 | 0 |
| nghttp2 | default | plain | binsbom, toolchain held out | 54/54 | 13 | 48 | 6 | 102 | 67 | 6 | 0 |
| nghttp2 | default | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 108 | 0 |
| nghttp2 | default | scrubbed | binsbom | 54/54 | 48 | 54 | 0 | 108 | 33 | 0 | 0 |
| nghttp2 | default | scrubbed | binsbom, toolchain held out | 54/54 | 19 | 54 | 0 | 108 | 67 | 0 | 0 |
| nghttp2 | default | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 108 | 0 |
| nghttp2 | default | stripped | binsbom | 54/54 | 50 | 54 | 0 | 108 | 33 | 0 | 0 |
| nghttp2 | default | stripped | binsbom, toolchain held out | 54/54 | 19 | 54 | 0 | 108 | 67 | 0 | 0 |
| nghttp2 | gc | plain | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 66 | 0 |
| nghttp2 | gc | plain | binsbom | 54/54 | 50 | 54 | 0 | 66 | 66 | 0 | 0 |
| nghttp2 | gc | plain | binsbom, toolchain held out | 36/54 | 16 | 33 | 3 | 63 | 56 | 3 | 0 |
| nghttp2 | gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 66 | 0 |
| nghttp2 | gc | scrubbed | binsbom | 54/54 | 48 | 54 | 0 | 66 | 66 | 0 | 0 |
| nghttp2 | gc | scrubbed | binsbom, toolchain held out | 36/54 | 16 | 36 | 0 | 66 | 56 | 0 | 0 |
| nghttp2 | gc | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 66 | 0 |
| nghttp2 | gc | stripped | binsbom | 54/54 | 50 | 54 | 0 | 66 | 66 | 0 | 0 |
| nghttp2 | gc | stripped | binsbom, toolchain held out | 36/54 | 16 | 36 | 0 | 66 | 56 | 0 | 0 |
| pcre2 | default | plain | cve-bin-tool 3.4 | 15/54 | 12 | 12 | 3 | 10 | 10 | 20 | 0 |
| pcre2 | default | plain | binsbom | 54/54 | 54 | 54 | 0 | 30 | 0 | 0 | 0 |
| pcre2 | default | plain | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 30 | 60 | 0 | 0 |
| pcre2 | default | scrubbed | cve-bin-tool 3.4 | 3/54 | 0 | 0 | 3 | 0 | 0 | 30 | 0 |
| pcre2 | default | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 30 | 0 | 0 | 0 |
| pcre2 | default | scrubbed | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 30 | 60 | 0 | 0 |
| pcre2 | default | stripped | cve-bin-tool 3.4 | 15/54 | 12 | 12 | 3 | 10 | 10 | 20 | 0 |
| pcre2 | default | stripped | binsbom | 54/54 | 54 | 54 | 0 | 30 | 0 | 0 | 0 |
| pcre2 | default | stripped | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 30 | 60 | 0 | 0 |
| pcre2 | gc | plain | cve-bin-tool 3.4 | 12/54 | 12 | 12 | 0 | 10 | 10 | 20 | 0 |
| pcre2 | gc | plain | binsbom | 54/54 | 54 | 54 | 0 | 30 | 0 | 0 | 0 |
| pcre2 | gc | plain | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 30 | 60 | 0 | 0 |
| pcre2 | gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 30 | 0 |
| pcre2 | gc | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 30 | 0 | 0 | 0 |
| pcre2 | gc | scrubbed | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 30 | 60 | 0 | 0 |
| pcre2 | gc | stripped | cve-bin-tool 3.4 | 12/54 | 12 | 12 | 0 | 10 | 10 | 20 | 0 |
| pcre2 | gc | stripped | binsbom | 54/54 | 54 | 54 | 0 | 30 | 0 | 0 | 0 |
| pcre2 | gc | stripped | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 30 | 60 | 0 | 0 |
| sqlite | default | plain | cve-bin-tool 3.4 | 54/54 | 54 | 54 | 0 | 99 | 0 | 0 | 0 |
| sqlite | default | plain | binsbom | 54/54 | 54 | 54 | 0 | 99 | 0 | 0 | 0 |
| sqlite | default | plain | binsbom, toolchain held out | 0/54 | 0 | 0 | 0 | 0 | 0 | 99 | 0 |
| sqlite | default | scrubbed | cve-bin-tool 3.4 | 54/54 | 54 | 54 | 0 | 99 | 0 | 0 | 0 |
| sqlite | default | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 99 | 0 | 0 | 0 |
| sqlite | default | scrubbed | binsbom, toolchain held out | 0/54 | 0 | 0 | 0 | 0 | 0 | 99 | 0 |
| sqlite | default | stripped | cve-bin-tool 3.4 | 54/54 | 54 | 54 | 0 | 99 | 0 | 0 | 0 |
| sqlite | default | stripped | binsbom | 54/54 | 54 | 54 | 0 | 99 | 0 | 0 | 0 |
| sqlite | default | stripped | binsbom, toolchain held out | 0/54 | 0 | 0 | 0 | 0 | 0 | 99 | 0 |
| sqlite | gc | plain | cve-bin-tool 3.4 | 42/54 | 42 | 42 | 0 | 66 | 11 | 0 | 0 |
| sqlite | gc | plain | binsbom | 54/54 | 44 | 54 | 0 | 66 | 0 | 0 | 0 |
| sqlite | gc | plain | binsbom, toolchain held out | 0/54 | 0 | 0 | 0 | 0 | 0 | 66 | 0 |
| sqlite | gc | scrubbed | cve-bin-tool 3.4 | 42/54 | 42 | 42 | 0 | 66 | 11 | 0 | 0 |
| sqlite | gc | scrubbed | binsbom | 54/54 | 44 | 54 | 0 | 66 | 0 | 0 | 0 |
| sqlite | gc | scrubbed | binsbom, toolchain held out | 0/54 | 0 | 0 | 0 | 0 | 0 | 66 | 0 |
| sqlite | gc | stripped | cve-bin-tool 3.4 | 42/54 | 42 | 42 | 0 | 66 | 11 | 0 | 0 |
| sqlite | gc | stripped | binsbom | 54/54 | 44 | 54 | 0 | 66 | 0 | 0 | 0 |
| sqlite | gc | stripped | binsbom, toolchain held out | 0/54 | 0 | 0 | 0 | 0 | 0 | 66 | 0 |
| zlib | default | plain | cve-bin-tool 3.4 | 45/54 | 45 | 45 | 0 | 48 | 60 | 0 | 0 |
| zlib | default | plain | binsbom | 54/54 | 54 | 54 | 0 | 48 | 0 | 0 | 0 |
| zlib | default | plain | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 48 | 12 | 0 | 0 |
| zlib | default | scrubbed | cve-bin-tool 3.4 | 9/54 | 0 | 0 | 0 | 0 | 0 | 48 | 0 |
| zlib | default | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 48 | 0 | 0 | 0 |
| zlib | default | scrubbed | binsbom, toolchain held out | 54/54 | 36 | 54 | 0 | 48 | 18 | 0 | 0 |
| zlib | default | stripped | cve-bin-tool 3.4 | 45/54 | 45 | 45 | 0 | 48 | 60 | 0 | 0 |
| zlib | default | stripped | binsbom | 54/54 | 54 | 54 | 0 | 48 | 0 | 0 | 0 |
| zlib | default | stripped | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 48 | 12 | 0 | 0 |
| zlib | gc | plain | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 33 | 0 |
| zlib | gc | plain | binsbom | 54/54 | 45 | 54 | 0 | 33 | 0 | 0 | 0 |
| zlib | gc | plain | binsbom, toolchain held out | 54/54 | 36 | 54 | 0 | 33 | 33 | 0 | 0 |
| zlib | gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 33 | 0 |
| zlib | gc | scrubbed | binsbom | 54/54 | 45 | 54 | 0 | 33 | 0 | 0 | 0 |
| zlib | gc | scrubbed | binsbom, toolchain held out | 54/54 | 36 | 54 | 0 | 33 | 33 | 0 | 0 |
| zlib | gc | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 33 | 0 |
| zlib | gc | stripped | binsbom | 54/54 | 45 | 54 | 0 | 33 | 0 | 0 | 0 |
| zlib | gc | stripped | binsbom, toolchain held out | 54/54 | 36 | 54 | 0 | 33 | 33 | 0 | 0 |
| zstd | default | plain | cve-bin-tool 3.4 | 43/54 | 43 | 43 | 0 | 10 | 6 | 2 | 0 |
| zstd | default | plain | binsbom | 54/54 | 54 | 54 | 0 | 12 | 3 | 0 | 27 |
| zstd | default | plain | binsbom, toolchain held out | 54/54 | 26 | 54 | 0 | 12 | 8 | 0 | 0 |
| zstd | default | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 12 | 0 |
| zstd | default | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 12 | 3 | 0 | 27 |
| zstd | default | scrubbed | binsbom, toolchain held out | 54/54 | 26 | 54 | 0 | 12 | 8 | 0 | 0 |
| zstd | default | stripped | cve-bin-tool 3.4 | 43/54 | 43 | 43 | 0 | 10 | 6 | 2 | 0 |
| zstd | default | stripped | binsbom | 54/54 | 54 | 54 | 0 | 12 | 3 | 0 | 27 |
| zstd | default | stripped | binsbom, toolchain held out | 54/54 | 26 | 54 | 0 | 12 | 8 | 0 | 0 |
| zstd | gc | plain | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 12 | 0 |
| zstd | gc | plain | binsbom | 54/54 | 54 | 54 | 0 | 12 | 0 | 0 | 21 |
| zstd | gc | plain | binsbom, toolchain held out | 54/54 | 26 | 54 | 0 | 12 | 8 | 0 | 0 |
| zstd | gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 12 | 0 |
| zstd | gc | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 12 | 0 | 0 | 21 |
| zstd | gc | scrubbed | binsbom, toolchain held out | 54/54 | 26 | 54 | 0 | 12 | 8 | 0 | 0 |
| zstd | gc | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 12 | 0 |
| zstd | gc | stripped | binsbom | 54/54 | 54 | 54 | 0 | 12 | 0 | 0 | 21 |
| zstd | gc | stripped | binsbom, toolchain held out | 54/54 | 26 | 54 | 0 | 12 | 8 | 0 | 0 |

## Release held out of the DB

Binaries of c-ares 1.18.1, c-ares 1.26.0, expat 2.5.0, expat 2.6.3, json-c 0.11, json-c 0.13.1, libmodbus 3.1.10, libmodbus 3.1.6, libyaml 0.1.6, libyaml 0.2.2, lz4 1.8.3, lz4 1.9.3, mbedtls 2.28.4, mbedtls 3.5.2, nghttp2 1.40.0, nghttp2 1.57.0, pcre2 10.34, pcre2 10.40, sqlite 3.39.2, sqlite 3.43.1, zlib 1.2.12, zlib 1.3, zstd 1.3.7, zstd 1.5.5, scanned with a DB that has every other release and toolchain.

| library | tool | detected | version in set | CVE TP | CVE FP | CVE FN |
|---|---|---|---|---|---|---|
| c-ares | cve-bin-tool 3.4 | 0/108 | 0 | 0 | 0 | 171 |
| c-ares | binsbom, release in DB | 108/108 | 108 | 171 | 0 | 0 |
| c-ares | binsbom, release held out | 96/108 | 0 | 153 | 222 | 18 |
| expat | cve-bin-tool 3.4 | 108/108 | 48 | 84 | 12 | 78 |
| expat | binsbom, release in DB | 108/108 | 108 | 162 | 0 | 0 |
| expat | binsbom, release held out | 108/108 | 0 | 162 | 324 | 0 |
| json-c | cve-bin-tool 3.4 | 14/108 | 0 | 0 | 0 | 144 |
| json-c | binsbom, release in DB | 84/108 | 84 | 120 | 0 | 24 |
| json-c | binsbom, release held out | 81/108 | 0 | 99 | 9 | 45 |
| libmodbus | cve-bin-tool 3.4 | 64/108 | 28 | 28 | 112 | 116 |
| libmodbus | binsbom, release in DB | 90/108 | 90 | 144 | 60 | 0 |
| libmodbus | binsbom, release held out | 90/108 | 4 | 48 | 198 | 96 |
| libyaml | cve-bin-tool 3.4 | 48/108 | 48 | 16 | 8 | 20 |
| libyaml | binsbom, release in DB | 108/108 | 108 | 36 | 0 | 0 |
| libyaml | binsbom, release held out | 108/108 | 0 | 30 | 30 | 6 |
| lz4 | cve-bin-tool 3.4 | 0/108 | 0 | 0 | 0 | 135 |
| lz4 | binsbom, release in DB | 90/108 | 90 | 117 | 0 | 18 |
| lz4 | binsbom, release held out | 36/108 | 0 | 54 | 18 | 81 |
| mbedtls | cve-bin-tool 3.4 | 24/108 | 24 | 24 | 24 | 30 |
| mbedtls | binsbom, release in DB | 108/108 | 108 | 54 | 0 | 0 |
| mbedtls | binsbom, release held out | 102/108 | 0 | 54 | 303 | 0 |
| nghttp2 | cve-bin-tool 3.4 | 0/108 | 0 | 0 | 0 | 198 |
| nghttp2 | binsbom, release in DB | 108/108 | 108 | 198 | 135 | 0 |
| nghttp2 | binsbom, release held out | 108/108 | 0 | 198 | 318 | 0 |
| pcre2 | cve-bin-tool 3.4 | 16/108 | 16 | 16 | 16 | 56 |
| pcre2 | binsbom, release in DB | 108/108 | 108 | 72 | 0 | 0 |
| pcre2 | binsbom, release held out | 108/108 | 0 | 72 | 360 | 0 |
| sqlite | cve-bin-tool 3.4 | 96/108 | 96 | 135 | 9 | 0 |
| sqlite | binsbom, release in DB | 108/108 | 108 | 135 | 0 | 0 |
| sqlite | binsbom, release held out | 108/108 | 0 | 90 | 225 | 45 |
| zlib | cve-bin-tool 3.4 | 18/108 | 18 | 12 | 24 | 15 |
| zlib | binsbom, release in DB | 108/108 | 108 | 27 | 0 | 0 |
| zlib | binsbom, release held out | 108/108 | 0 | 27 | 84 | 0 |
| zstd | cve-bin-tool 3.4 | 30/108 | 30 | 10 | 6 | 26 |
| zstd | binsbom, release in DB | 108/108 | 108 | 36 | 3 | 0 |
| zstd | binsbom, release held out | 108/108 | 0 | 36 | 18 | 0 |

## How binsbom identified the library (positives)

| library | DB | fingerprint (code) | data tables only | banner string only | not found |
|---|---|---|---|---|---|
| c-ares | binsbom | 324 | 0 | 0 | 0 |
| c-ares | binsbom, toolchain held out | 0 | 159 | 0 | 165 |
| expat | binsbom | 324 | 0 | 0 | 0 |
| expat | binsbom, toolchain held out | 0 | 324 | 0 | 0 |
| json-c | binsbom | 270 | 0 | 0 | 54 |
| json-c | binsbom, toolchain held out | 0 | 72 | 0 | 252 |
| libmodbus | binsbom | 270 | 0 | 0 | 54 |
| libmodbus | binsbom, toolchain held out | 0 | 144 | 96 | 84 |
| libyaml | binsbom | 324 | 0 | 0 | 0 |
| libyaml | binsbom, toolchain held out | 0 | 216 | 72 | 36 |
| lz4 | binsbom | 276 | 0 | 0 | 48 |
| lz4 | binsbom, toolchain held out | 0 | 60 | 0 | 264 |
| mbedtls | binsbom | 324 | 0 | 0 | 0 |
| mbedtls | binsbom, toolchain held out | 0 | 216 | 0 | 108 |
| nghttp2 | binsbom | 324 | 0 | 0 | 0 |
| nghttp2 | binsbom, toolchain held out | 0 | 270 | 0 | 54 |
| pcre2 | binsbom | 324 | 0 | 0 | 0 |
| pcre2 | binsbom, toolchain held out | 0 | 324 | 0 | 0 |
| sqlite | binsbom | 324 | 0 | 0 | 0 |
| sqlite | binsbom, toolchain held out | 0 | 0 | 0 | 324 |
| zlib | binsbom | 324 | 0 | 0 | 0 |
| zlib | binsbom, toolchain held out | 0 | 324 | 0 | 0 |
| zstd | binsbom | 324 | 0 | 0 | 0 |
| zstd | binsbom, toolchain held out | 0 | 324 | 0 | 0 |

## Per CVE (all positives): flagged by each tool vs truly present

| library | CVE | truly present | cve-bin-tool flagged (FP) | binsbom flagged (FP) | held out flagged (FP) |
|---|---|---|---|---|---|
| c-ares | CVE-2020-14354 | 27 | 0 (0) | 27 (0) | 96 (84) |
| c-ares | CVE-2020-22217 | 18 | 0 (0) | 27 (9) | 96 (96) |
| c-ares | CVE-2021-3672 | 90 | 0 (0) | 90 (0) | 96 (60) |
| c-ares | CVE-2022-4904 | 108 | 0 (0) | 108 (0) | 96 (24) |
| c-ares | CVE-2023-31130 | 180 | 0 (0) | 180 (0) | 96 (0) |
| c-ares | CVE-2024-25629 | 225 | 0 (0) | 225 (0) | 120 (0) |
| c-ares | CVE-2025-62408 | 45 | 0 (0) | 45 (0) | 39 (0) |
| expat | CVE-2022-23852 | 54 | 24 (0) | 54 (0) | 180 (126) |
| expat | CVE-2022-25236 | 72 | 48 (8) | 72 (0) | 204 (132) |
| expat | CVE-2022-43680 | 72 | 48 (8) | 72 (0) | 204 (132) |
| expat | CVE-2024-28757 | 108 | 72 (12) | 108 (0) | 228 (120) |
| expat | CVE-2024-45490 | 216 | 96 (0) | 216 (0) | 252 (36) |
| expat | CVE-2024-50602 | 180 | 120 (20) | 180 (0) | 276 (96) |
| json-c | CVE-2013-6370 | 54 | 0 (0) | 54 (0) | 0 (0) |
| json-c | CVE-2013-6371 | 90 | 0 (0) | 54 (0) | 0 (0) |
| json-c | CVE-2020-12762 | 180 | 0 (0) | 198 (36) | 60 (0) |
| libmodbus | CVE-2019-14462 | 36 | 98 (74) | 72 (36) | 92 (62) |
| libmodbus | CVE-2019-14463 | 36 | 98 (74) | 72 (36) | 92 (62) |
| libmodbus | CVE-2022-0367 | 108 | 150 (78) | 120 (12) | 162 (72) |
| libmodbus | CVE-2023-26793 | 36 | 2 (0) | 72 (36) | 44 (14) |
| libmodbus | CVE-2024-10918 | 36 | 2 (2) | 72 (36) | 44 (14) |
| libmodbus | CVE-2024-34244 | 36 | 2 (0) | 72 (36) | 44 (14) |
| libyaml | CVE-2013-6393 | 36 | 24 (8) | 36 (0) | 136 (104) |
| libyaml | CVE-2014-2525 | 72 | 48 (16) | 72 (0) | 160 (96) |
| libyaml | CVE-2014-9130 | 72 | 48 (16) | 72 (0) | 160 (96) |
| lz4 | CVE-2019-17543 | 90 | 0 (0) | 93 (3) | 36 (24) |
| lz4 | CVE-2021-3520 | 135 | 0 (0) | 114 (0) | 30 (0) |
| mbedtls | CVE-2021-43666 | 54 | 36 (0) | 54 (0) | 108 (54) |
| mbedtls | CVE-2022-46392 | 36 | 12 (0) | 36 (0) | 62 (26) |
| mbedtls | CVE-2023-43615 | 54 | 36 (0) | 54 (0) | 128 (74) |
| mbedtls | CVE-2024-23775 | 54 | 36 (36) | 54 (0) | 128 (74) |
| mbedtls | CVE-2024-45158 | 18 | 12 (6) | 18 (0) | 44 (26) |
| mbedtls | CVE-2024-45159 | 18 | 36 (24) | 18 (0) | 108 (90) |
| nghttp2 | CVE-2018-1000168 | 36 | 0 (0) | 36 (0) | 45 (9) |
| nghttp2 | CVE-2020-11080 | 54 | 0 (0) | 108 (54) | 66 (21) |
| nghttp2 | CVE-2023-35945 | 108 | 0 (0) | 108 (0) | 156 (48) |
| nghttp2 | CVE-2023-44487 | 81 | 0 (0) | 81 (0) | 198 (117) |
| nghttp2 | CVE-2024-28182 | 108 | 0 (0) | 216 (108) | 183 (75) |
| nghttp2 | CVE-2026-27135 | 135 | 0 (0) | 270 (135) | 234 (99) |
| pcre2 | CVE-2017-8399 | 18 | 8 (0) | 18 (0) | 54 (36) |
| pcre2 | CVE-2025-58050 | 18 | 8 (0) | 18 (0) | 54 (36) |
| pcre2 | CVE-2026-89160 | 54 | 24 (0) | 54 (0) | 162 (108) |
| pcre2 | CVE-2026-89157 | 72 | 32 (32) | 72 (0) | 216 (144) |
| pcre2 | CVE-2026-89162 | 18 | 8 (8) | 18 (0) | 54 (36) |
| sqlite | CVE-2021-20227 | 45 | 48 (3) | 45 (0) | 0 (0) |
| sqlite | CVE-2022-35737 | 90 | 96 (6) | 90 (0) | 0 (0) |
| sqlite | CVE-2024-0232 | 45 | 48 (3) | 45 (0) | 0 (0) |
| sqlite | CVE-2025-29087 | 45 | 48 (3) | 45 (0) | 0 (0) |
| sqlite | CVE-2025-29088 | 45 | 48 (3) | 45 (0) | 0 (0) |
| sqlite | CVE-2025-6965 | 225 | 240 (15) | 225 (0) | 0 (0) |
| zlib | CVE-2016-9840 | 36 | 18 (6) | 36 (0) | 36 (0) |
| zlib | CVE-2016-9841 | 36 | 18 (6) | 36 (0) | 66 (30) |
| zlib | CVE-2016-9842 | 18 | 18 (6) | 18 (0) | 66 (48) |
| zlib | CVE-2018-25032 | 72 | 36 (12) | 72 (0) | 108 (36) |
| zlib | CVE-2022-37434 | 81 | 54 (18) | 81 (0) | 108 (27) |
| zlib | CVE-2023-45853 | 0 | 72 (72) | 0 (0) | 0 (0) |
| zstd | CVE-2019-11922 | 72 | 32 (12) | 81 (9) | 120 (48) |

## Negative controls: anything reported where neither library is present

| binary | cve-bin-tool 3.4 | binsbom | binsbom, held out |
|---|---|---|---|
| neg/busybox.plain | - | - | - |
| neg/busybox.stripped | - | - | - |
| neg/libdeflate.plain | - | - | - |
| neg/libdeflate.stripped | - | - | - |
| neg/hello.plain | - | - | - |
| neg/hello.stripped | - | - | - |
| neg/xz.plain | - | - | - |
| neg/xz.stripped | - | - | - |
| neg/bzip2.plain | - | - | - |
| neg/bzip2.stripped | - | - | - |
| neg/openssl.plain | - | - | - |
| neg/openssl.stripped | - | - | - |
