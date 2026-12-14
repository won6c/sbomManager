# binsbom vs cve-bin-tool: zlib in static ELF

324 binaries = 6 zlib versions x 3 toolchains x 3 apps x 2 link modes x 3 variants,
plus 10 negative controls with no zlib (busybox, libdeflate, hello, xz, bzip2; plain and stripped).
Truth: built version + linked functions (`nm` on the unstripped build).
A CVE counts as truly present only when the version is in the NVD range and every
function the fix touched is linked. FP = flagged but not present; FN = present but not flagged.
"toolchain held out" = fingerprint DB built without the target's compiler/flags.

| link | variant | tool | detected | version exact | version in set | version wrong | CVE TP | CVE FP | CVE FN |
|---|---|---|---|---|---|---|---|---|---|
| default | plain | cve-bin-tool 3.4 | 45/54 | 45 | 45 | 0 | 48 | 60 | 0 |
| default | plain | binsbom | 54/54 | 54 | 54 | 0 | 48 | 0 | 0 |
| default | plain | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 48 | 12 | 0 |
| default | scrubbed | cve-bin-tool 3.4 | 9/54 | 0 | 0 | 0 | 0 | 0 | 48 |
| default | scrubbed | binsbom | 54/54 | 54 | 54 | 0 | 48 | 0 | 0 |
| default | scrubbed | binsbom, toolchain held out | 54/54 | 36 | 54 | 0 | 48 | 18 | 0 |
| default | stripped | cve-bin-tool 3.4 | 45/54 | 45 | 45 | 0 | 48 | 60 | 0 |
| default | stripped | binsbom | 54/54 | 54 | 54 | 0 | 48 | 0 | 0 |
| default | stripped | binsbom, toolchain held out | 54/54 | 54 | 54 | 0 | 48 | 12 | 0 |
| gc | plain | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 33 |
| gc | plain | binsbom | 54/54 | 45 | 54 | 0 | 33 | 0 | 0 |
| gc | plain | binsbom, toolchain held out | 54/54 | 36 | 54 | 0 | 33 | 33 | 0 |
| gc | scrubbed | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 33 |
| gc | scrubbed | binsbom | 54/54 | 45 | 54 | 0 | 33 | 0 | 0 |
| gc | scrubbed | binsbom, toolchain held out | 54/54 | 36 | 54 | 0 | 33 | 33 | 0 |
| gc | stripped | cve-bin-tool 3.4 | 0/54 | 0 | 0 | 0 | 0 | 0 | 33 |
| gc | stripped | binsbom | 54/54 | 45 | 54 | 0 | 33 | 0 | 0 |
| gc | stripped | binsbom, toolchain held out | 54/54 | 36 | 54 | 0 | 33 | 33 | 0 |
| all | all | cve-bin-tool 3.4 | 99/324 | 90 | 90 | 0 | 96 | 120 | 147 |
| all | all | binsbom | 324/324 | 297 | 324 | 0 | 243 | 0 | 0 |
| all | all | binsbom, toolchain held out | 324/324 | 252 | 324 | 0 | 243 | 141 | 0 |

## How binsbom identified zlib (positives)

| DB | fingerprint (code) | data tables only | banner string only | not found |
|---|---|---|---|---|
| binsbom | 324 | 0 | 0 | 0 |
| binsbom, toolchain held out | 0 | 324 | 0 | 0 |

## Negative controls: zlib reported where there is none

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
