# Firmware rootfs: binsbom vs Syft

Both tools' CycloneDX output scored against `rootfs.expected.json` (path + name + version must all match). Syft 1.57.2 runs in its official image.

This rootfs favours binsbom: four of its five library binaries use releases that are in the fingerprint DB (only `/lib/libz.so.1`, zlib 1.3.2, is not). `/usr/bin/gzip-lite` (libdeflate) and `/usr/bin/xz` are negatives with no truth row. Unseen releases and toolchains are measured in RESULTS.md.

| path | truth | how it is there | Syft 1.57.2 | binsbom |
|---|---|---|---|---|
| `/bin/busybox` | busybox 1.36.1 | own binary, named busybox | found | found |
| `/usr/bin/fw-updater` | mbedtls 3.6.0 | static, gcc -O2, banner present | **missed** | found |
| `/usr/sbin/logd` | zlib 1.2.11 | static, gcc -Os, gc-sections, banner removed | **missed** | found |
| `/usr/bin/csr-tool` | mbedtls 2.28.0 | static, clang -O2, gc-sections, no banner | **missed** | found |
| `/usr/bin/ssl-probe` | openssl 3.3.7 | static, distro libcrypto/libssl | **missed** | found |
| `/lib/libz.so.1` | zlib 1.3.2 | distro shared library (release not in the DB) | **missed** | found |
| `/lib/apk/db/installed` | zlib 1.3.2 | apk database | found | found |
| `/lib/apk/db/installed` | musl 1.2.5 | apk database | found | found |
| `/usr/bin/noted` | noted 1.0.0 | ELF .note.package | found | found |

**Found: Syft 4/9, binsbom 9/9.**

Reported but not in the truth table (wrong version or not there): Syft 0, binsbom 0.

| | Syft | binsbom |
|---|---|---|
| dependency edges | 1 (apk: zlib → musl) | 1 (ELF DT_NEEDED: zpipe → libz.so.1) |
| vulnerabilities with a VEX analysis | 0 (Syft does not match CVEs) | 10 {'code_not_present': 4, 'in_triage': 6} |
