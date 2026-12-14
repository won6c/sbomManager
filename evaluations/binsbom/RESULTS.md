# binsbom vs cve-bin-tool: libraries in static ELF

648 binaries = 2 libraries x 6 versions x 3 toolchains x 3 apps x 2 link modes x 3 variants,
plus 12 negative controls with neither library (busybox, libdeflate, hello, xz, bzip2, OpenSSL).
Patterns that also occur in background libraries (libgcrypt, nettle, hogweed, libsodium, wolfSSL; disjoint
from the negatives) are marked generic and never identify a library.
Truth: built version + linked functions (`nm` on the unstripped build).
A CVE counts as truly present only when the version is in the NVD range and the
functions the fix touched are linked. FP = flagged but not present; FN = present but not flagged.
"toolchain held out" = fingerprint DB built without the target's compiler/flags.

## Summary

| library | link | variant | tool | detected | version exact | version in set | version wrong | CVE TP | CVE FP | CVE FN | other library reported |
|---|---|---|---|---|---|---|---|---|---|---|---|
| zlib | all | all | cve-bin-tool 3.4 | 99/324 | 90 | 90 | 0 | 96 | 120 | 147 | 0 |
| zlib | all | all | binsbom | 324/324 | 297 | 324 | 0 | 243 | 0 | 0 | 0 |
| zlib | all | all | binsbom, toolchain held out | 324/324 | 252 | 324 | 0 | 243 | 141 | 0 | 0 |
| mbedtls | all | all | cve-bin-tool 3.4 | 72/324 | 72 | 72 | 0 | 102 | 66 | 132 | 0 |
| mbedtls | all | all | binsbom | 324/324 | 261 | 324 | 0 | 234 | 0 | 0 | 0 |
| mbedtls | all | all | binsbom, toolchain held out | 216/324 | 133 | 216 | 0 | 234 | 344 | 0 | 0 |
| all | all | all | cve-bin-tool 3.4 | 171/648 | 162 | 162 | 0 | 198 | 186 | 279 | 0 |
| all | all | all | binsbom | 648/648 | 558 | 648 | 0 | 477 | 0 | 0 | 0 |
| all | all | all | binsbom, toolchain held out | 540/648 | 385 | 540 | 0 | 477 | 485 | 0 | 0 |

## By condition

| library | link | variant | tool | detected | version exact | version in set | version wrong | CVE TP | CVE FP | CVE FN | other library reported |
|---|---|---|---|---|---|---|---|---|---|---|---|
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

## Release held out of the DB

Binaries of mbedtls 2.28.4, mbedtls 3.5.2, zlib 1.2.12, zlib 1.3, scanned with a DB that has every other release and toolchain.

| library | tool | detected | version in set | CVE TP | CVE FP | CVE FN |
|---|---|---|---|---|---|---|
| zlib | cve-bin-tool 3.4 | 18/108 | 18 | 12 | 24 | 15 |
| zlib | binsbom, release in DB | 108/108 | 108 | 27 | 0 | 0 |
| zlib | binsbom, release held out | 108/108 | 0 | 27 | 84 | 0 |
| mbedtls | cve-bin-tool 3.4 | 24/108 | 24 | 24 | 24 | 30 |
| mbedtls | binsbom, release in DB | 108/108 | 108 | 54 | 0 | 0 |
| mbedtls | binsbom, release held out | 102/108 | 0 | 54 | 303 | 0 |

## How binsbom identified the library (positives)

| library | DB | fingerprint (code) | data tables only | banner string only | not found |
|---|---|---|---|---|---|
| zlib | binsbom | 324 | 0 | 0 | 0 |
| zlib | binsbom, toolchain held out | 0 | 324 | 0 | 0 |
| mbedtls | binsbom | 324 | 0 | 0 | 0 |
| mbedtls | binsbom, toolchain held out | 0 | 216 | 0 | 108 |

## Per CVE (all positives): flagged by each tool vs truly present

| library | CVE | truly present | cve-bin-tool flagged (FP) | binsbom flagged (FP) | held out flagged (FP) |
|---|---|---|---|---|---|
| zlib | CVE-2016-9840 | 36 | 18 (6) | 36 (0) | 36 (0) |
| zlib | CVE-2016-9841 | 36 | 18 (6) | 36 (0) | 66 (30) |
| zlib | CVE-2016-9842 | 18 | 18 (6) | 18 (0) | 66 (48) |
| zlib | CVE-2018-25032 | 72 | 36 (12) | 72 (0) | 108 (36) |
| zlib | CVE-2022-37434 | 81 | 54 (18) | 81 (0) | 108 (27) |
| zlib | CVE-2023-45853 | 0 | 72 (72) | 0 (0) | 0 (0) |
| mbedtls | CVE-2021-43666 | 54 | 36 (0) | 54 (0) | 108 (54) |
| mbedtls | CVE-2022-46392 | 36 | 12 (0) | 36 (0) | 62 (26) |
| mbedtls | CVE-2023-43615 | 54 | 36 (0) | 54 (0) | 128 (74) |
| mbedtls | CVE-2024-23775 | 54 | 36 (36) | 54 (0) | 128 (74) |
| mbedtls | CVE-2024-45158 | 18 | 12 (6) | 18 (0) | 44 (26) |
| mbedtls | CVE-2024-45159 | 18 | 36 (24) | 18 (0) | 108 (90) |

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
