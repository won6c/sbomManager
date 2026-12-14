# binsbom evaluation

Reproduces `RESULTS.md`. Everything under test is built inside Docker from
pinned sources; no host binaries are scanned.

```sh
sh evaluations/binsbom/corpus/fetch.sh                 # zlib tarballs, sha256-checked
docker build -t binsbom-corpus evaluations/binsbom/corpus
docker run --rm -u $(id -u):$(id -g) -v $PWD/corpus_out:/out binsbom-corpus
pip install cve-bin-tool==3.4                            # baseline
python evaluations/binsbom/evaluate.py corpus_out       # writes RESULTS.md, results.jsonl
```

## Corpus

| axis | values | why |
|---|---|---|
| zlib version | 1.2.8, 1.2.11, 1.2.12, 1.2.13, 1.3, 1.3.1 | spans the NVD ranges of the six CVEs below |
| toolchain | gcc -O2, gcc -Os, clang -O2 (all `-ffunction-sections -fdata-sections`) | the held-out run removes the target's toolchain from the DB |
| app | `inflate_only`, `deflate_only`, `gzip_header` | which zlib code the linker pulls in |
| link | default, `-Wl,--gc-sections` | gc drops unreferenced functions and the banner strings |
| variant | plain, stripped, stripped + version strings overwritten | what an analyst actually receives |
| negatives | busybox (own gunzip), libdeflate, hello; xz, bzip2 added after the data thresholds were set | zlib must not be reported |

## Ground truth

- version: the tarball the binary was built from.
- linked functions: `nm` on the unstripped build (`*.syms`).
- a CVE is present when the version is inside the NVD range **and** every function its
  fix touched is linked (`src/binsbom/data/zlib_cves.json`, each entry links the fix commit).

## CVEs

| CVE | NVD range | functions the fix touched | note |
|---|---|---|---|
| CVE-2016-9840 | 1.2.0.6 ≤ v < 1.2.9 | `inflate_table` | |
| CVE-2016-9841 | 1.2.0 ≤ v < 1.2.9 | `inflate_fast` | |
| CVE-2016-9842 | 1.2.3.4 ≤ v < 1.2.9 | `inflateMark` | |
| CVE-2018-25032 | 1.2.2.2 ≤ v < 1.2.12 | `deflate` | compression path only |
| CVE-2022-37434 | v ≤ 1.2.12 | `inflate` + `inflateGetHeader` | NVD: only callers of inflateGetHeader |
| CVE-2023-45853 | v < 1.3.1 | `zipOpenNewFileInZip4_64` | minizip, not part of libz |

## Limits of this evaluation

- One library, one architecture (x86_64), musl static links.
- The fingerprint DB is built from the same library builds the targets link. The
  "held out" column is the honest number for an unknown vendor toolchain.
- "Linked" is not "reachable": a linked `inflateMark` that the program never calls
  still counts as present. The tool only removes CVEs whose code is absent.
- Ground truth for CVE→function comes from reading each fix commit; a wrong
  mapping would bias both tools' scores the same way.
