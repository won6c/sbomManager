# binsbom evaluation

Reproduces `RESULTS.md`. Everything under test is built inside Docker from
pinned sources; no host binaries are scanned.

```sh
sh evaluations/binsbom/corpus/fetch.sh                 # every libs/*/ tarball, sha256-checked
docker build -t binsbom-corpus evaluations/binsbom/corpus
docker run --rm -u $(id -u):$(id -g) -v $PWD/corpus_out:/out binsbom-corpus
pip install cve-bin-tool==3.4                            # baseline
python evaluations/binsbom/evaluate.py corpus_out       # writes RESULTS.md, results.jsonl
# firmware rootfs vs Syft (needs a DB, see the main README)
sh evaluations/binsbom/run_rootfs.sh corpus_out db_all.json   # writes ROOTFS_RESULTS.md
```

Three DB conditions are measured: everything in the DB; the target's toolchain
removed (`toolchain held out`); two releases per library removed (`release held out`,
listed in each `corpus/libs/*/meta.json` as `held_out`).

## Corpus

| axis | values | why |
|---|---|---|
| library | releases (6 each) |
|---|---|
| c-ares | 1.16.0, 1.16.1, 1.18.1, 1.19.0, 1.26.0, 1.34.5 |
| expat | 2.4.1, 2.4.4, 2.5.0, 2.6.2, 2.6.3, 2.6.4 |
| json-c | 0.10, 0.11, 0.12.1, 0.13.1, 0.14, 0.15 |
| libmodbus | 3.1.3, 3.1.5, 3.1.6, 3.1.7, 3.1.10, 3.1.11 |
| libyaml | 0.1.4, 0.1.5, 0.1.6, 0.1.7, 0.2.2, 0.2.5 |
| lz4 | 1.8.0, 1.8.3, 1.9.2, 1.9.3, 1.9.4, 1.10.0 |
| mbedTLS | 2.28.0, 2.28.4, 2.28.8, 3.4.1, 3.5.2, 3.6.0 |
| nghttp2 | 1.31.0, 1.40.0, 1.55.0, 1.57.0, 1.61.0, 1.68.1 |
| pcre2 | 10.23, 10.32, 10.34, 10.40, 10.45, 10.48 |
| sqlite | 3.34.0, 3.39.1, 3.39.2, 3.43.1, 3.49.0, 3.50.4 |
| zlib | 1.2.8, 1.2.11, 1.2.12, 1.2.13, 1.3, 1.3.1 |
| zstd | 1.3.4, 1.3.7, 1.4.5, 1.5.0, 1.5.5, 1.5.7 |

12 libraries x 6 releases x 3 toolchains x 3 apps x 2 link modes x 3 variants = 3,888 binaries.

| axis | values | why |
|---|---|---|
| toolchain | gcc -O2, gcc -Os, clang -O2 (all `-ffunction-sections -fdata-sections`) | the held-out run removes the target's toolchain from the DB |
| app | three per library (`corpus/apps/<library>/*.c`), e.g. zlib: `inflate_only`, `deflate_only`, `gzip_header` | which library code the linker pulls in |
| link | default, `-Wl,--gc-sections` | gc drops unreferenced functions and the banner strings |
| variant | plain, stripped, stripped + version strings overwritten | what an analyst actually receives |
| negatives | busybox (own gunzip), libdeflate, hello; xz, bzip2 added after the data thresholds were set; static OpenSSL | neither library may be reported |
| background | libgcrypt, nettle, hogweed, libsodium, wolfSSL (not scanned) | patterns also found here are generic (spec constants) and never identify a library |

## Ground truth

- version: the tarball the binary was built from.
- linked functions: `nm` on the unstripped build (`*.syms`).
- a CVE is present when the version is inside the NVD range **and** every function its
  fix touched is linked (`src/binsbom/data/*_cves.json`, each entry names the fix).

## CVEs

zlib and mbedTLS below as examples; every library's list is in `src/binsbom/data/<library>_cves.json`.

| CVE | NVD range | functions the fix touched | note |
|---|---|---|---|
| CVE-2016-9840 | 1.2.0.6 ≤ v < 1.2.9 | `inflate_table` | |
| CVE-2016-9841 | 1.2.0 ≤ v < 1.2.9 | `inflate_fast` | |
| CVE-2016-9842 | 1.2.3.4 ≤ v < 1.2.9 | `inflateMark` | |
| CVE-2018-25032 | 1.2.2.2 ≤ v < 1.2.12 | `deflate` | compression path only |
| CVE-2022-37434 | v ≤ 1.2.12 | `inflate` + `inflateGetHeader` | NVD: only callers of inflateGetHeader |
| CVE-2023-45853 | v < 1.3.1 | `zipOpenNewFileInZip4_64` | minizip, not part of libz |

mbedTLS (ranges from NVD, merged across the `arm` and `trustedfirmware` CPEs;
each function checked by diffing the last vulnerable and first fixed release):

| CVE | NVD range | functions the fix touched | note |
|---|---|---|---|
| CVE-2021-43666 | v ≤ 3.0.0 | `mbedtls_pkcs12_derivation` | the fix already shipped in 2.28.0 (ChangeLog); NVD's range is scored as is |
| CVE-2022-46392 | v < 2.28.2; 3.0.0 ≤ v < 3.3.0 | `mbedtls_mpi_exp_mod` | |
| CVE-2023-43615 | 2.0.0 ≤ v < 2.28.5; 3.0.0 ≤ v < 3.5.0 | `mbedtls_ssl_decrypt_buf` | NULL-cipher branch inside the function is not visible at function level |
| CVE-2024-23775 | 2.0.0 ≤ v < 2.28.7; 3.0.0 ≤ v < 3.5.2 | `mbedtls_x509_set_extension` | |
| CVE-2024-45158 | 3.6.0 ≤ v < 3.6.1 | `mbedtls_ecdsa_der_to_raw` or `mbedtls_ecdsa_raw_to_der` | |
| CVE-2024-45159 | 3.2.0 ≤ v < 3.6.1 | `mbedtls_ssl_tls13_process_certificate` + `mbedtls_ssl_tls13_handshake_server_step` | TLS 1.3 is compiled in by default only from 3.6.0 |

## Limits of this evaluation

- Twelve libraries, one architecture (x86_64), musl static links.
- Thresholds (`MIN_BIG_FUNCTION`, `EXACT_MAX_GAP`, the 5-table rule) were set on
  this corpus; the held-out runs and the negatives added afterwards are the check
  against overfitting, not a separate test set.
- The fingerprint DB is built from the same library builds the targets link. The
  "held out" rows are the honest numbers for an unknown vendor toolchain or release.
- "Linked" is not "reachable": a linked `inflateMark` that the program never calls
  still counts as present. The tool only removes CVEs whose code is absent.
- Ground truth for CVE→function comes from reading each fix commit; a wrong
  mapping would bias both tools' scores the same way.
