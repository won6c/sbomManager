# sbomManager

A static DevSecOps pipeline for the artifact that ships, not only its source tree. Standard scanners
(Syft, Grype, Semgrep, Gitleaks, Trivy) run from pinned images; this repository adds what they leave out:

- **What is inside a binary with no package record.** `openworld_presence` names the project that built an ELF
  file from the file's own strings and checks the name against that project's source. On 400 fresh Debian files,
  with a table built from the same Debian release: 66.5% named correctly [61.75, 71.25], 97.8% of the names given
  were right, and it says nothing when the evidence is thin
  ([method and results](evaluations/presence6/RESULTS_presence6.md)).
- **Whether the package database tells the truth.** `catalog --verify` compares installed files with the
  checksums their packages recorded, so a swapped library is reported.
- **A gate that fails closed.** Every version carries where it came from; missing provenance blocks.

## Quick start

Python 3.10+. The pipeline scripts also need Docker.

```sh
pip install -e '.[test]'
devsecops --help                              # every step
pytest                                        # offline, about a minute
```

## Static DevSecOps pipeline (`src/devsecops`)

Standard tools do the scanning; each runs from an image pinned by digest
([ci/tools.lock.json](ci/tools.lock.json)): Syft (SBOM), Grype (SCA), Semgrep CE (SAST),
Gitleaks (secrets), Trivy (IaC config), unblob (firmware extraction). What this repository adds
is around them, for the artifact that actually ships rather than the source tree:

| step | what it adds |
|---|---|
| `buildinfo` | for outputs this repository builds: the GNU ld map says which Debian static archives the linker took members from; `dpkg` names the source package and version (Debian 12, GNU ld 2.40 only). The record is written inside the build, so it is **self-reported and review-only**: it does not prove package or distro provenance, the map extent is not proof that the code is in the final file, and Grype matches on it are warnings that never change the gate. Attached to a shipped file only when the bytes are identical. A map that is truncated or names another output, a thin archive, or duplicate member names make the record `parse-ambiguous` (no component). Outputs listed in `BUILDINFO_EXPECT` are reported as `build record missing` when no record attaches, including when the Dockerfile has no `buildinfo` stage at all |
| `presence` | static libraries inside ELF files that have no package record (binsbom), as CycloneDX components **with no version and no CVE**: binsbom's version results did not transfer to external builds (below). It runs on every ELF file, whether or not a build record exists (both findings are kept; a build record names the same library through a pre-registered source-package table), and it only knows the 12 libraries in its DB. A release read from a version string (library name or a registered alias and the release in one string, e.g. zlib's ` deflate 1.2.13 Copyright …`) is added as a property, never as the version: a distro build keeps the upstream string after backporting fixes (Debian's `1.2.13.dfsg-1+deb12u1` still says `1.2.13`), so matching CVEs on it would report fixed bugs |
| `openworld_presence` | names what built an ELF file, with **no hand-made list**: from what the file says about itself (DT_SONAME, source paths, banners, copyright lines, error prefixes, user agents, words naming a Debian package), maps the name to a Debian source package by rule only, and accepts it only when the upstream source of that package contains other literals found in the file — never the strings that proposed the name. With the open-world pack (below) it also looks the file's strings up in a table generated from 21,079 Debian sources and says whether the file is `built-from` the named project or only `contains` its code (engine 6). Same contract as `presence` (no version, kept away from Grype). Offline unless `--fetch` (HTTPS to Debian only, signed indexes, sha256-checked). In the pipeline it runs with `OPENWORLD_PACK`, or with a prepared offline cache (`OPENWORLD_CACHE`, `OPENWORLD_SNAPSHOT`, `OPENWORLD_KEYRING`, optional `OPENWORLD_DF`; engine 4); merge then adds its names without a version and records `openworld: assessed`, otherwise `not assessed`. Pre-registered measurements: [presence2](evaluations/presence2/RESULTS_presence2.md), [presence3](evaluations/presence3/RESULTS_presence3.md), [presence4](evaluations/presence4/RESULTS_presence4.md), [presence5](evaluations/presence5/RESULTS_presence5.md), [presence6](evaluations/presence6/RESULTS_presence6.md), [presence7](evaluations/presence7/RESULTS_presence7.md), [presence8](evaluations/presence8/RESULTS_presence8.md) |
| `merge` | Syft SBOM + presence + build records; every version labelled with its provenance (package metadata / read from a binary / self-reported build record / unknown), always derived here: provenance labels already present in the input are dropped; every versioned component except presence findings and crypto assets goes to Grype |
| `drift` | source SBOM vs shipped-image SBOM by exact PURL (version dropped only): static-linked, base OS, expected, artifact-only, source-only, version mismatch, unresolved. Never joins by name |
| `gate` | Critical/High on package-metadata versions block, whatever the fix state; matches on versions read from a binary, from a self-reported build record, or of unknown provenance warn instead (an explicit list; any other or missing provenance keeps blocking). Reports lookup coverage in tiers (not assessed / coverage unknown / no match / matched), so that zero matches is not read as "no vulnerabilities" |
| `elf_hardening` | NX, PIE, RELRO, canary, FORTIFY as present / absent / **unknown** / n/a, reading PT_DYNAMIC so sstripped firmware binaries still work |
| `firmware` | unblob → root file system → the steps above + certificates/keys + Gitleaks. Extraction runs in a container with no network and capped CPU, memory, disk and depth; the later analyzers only read the extracted files (Syft, Grype, Gitleaks in containers without network, the Python steps on the runner) and execute nothing from the image |
| `crypto_inventory` | **experimental, not measured**: AES/DES/SHA-256 constant tables as CycloneDX `cryptographic-asset` |
| `plugins` | one config entry per analyzer, run in a pinned container with a time budget; a status envelope (ok / failed / timeout / skipped) so "not analysed" is never shown as "nothing found"; SARIF and CycloneDX outputs validated against the official schemas |

CI is split by trust ([devsecops-scan](.github/workflows/devsecops-scan.yml) /
[devsecops-report](.github/workflows/devsecops-report.yml)): the scan runs on `pull_request` with a read-only
token and the base commit's analysis code; publishing (SARIF upload, PR comment) happens in a
`workflow_run` job that GitHub always takes from the default branch, never checks out PR code, and
recomputes the gate itself. A PR can still falsify its own scan; the trusted record is the scan of `main`.

```sh
scripts/devsecops_pipeline.sh demo devsecops-demo:local out/ presence-db.json.gz     # source + image
BUILDINFO_EXPECT=/usr/local/bin/helper \
  scripts/devsecops_pipeline.sh examples/static-c static-c:local out/sc presence-db.json.gz  # with a build record
scripts/firmware_pipeline.sh openwrt.img.gz out/fw presence-db.json.gz               # firmware image
```

### Open-world pack

Engine 6 (engine 5 plus the role of its name) needs one file, `openworld-pack.bin` (186 MB, 104 MB as the release asset `openworld-pack.bin.xz`, sha256 in
[ci/openworld-pack.sha256](ci/openworld-pack.sha256)). It holds hashes of string constants, not source text.

```sh
xz -dk openworld-pack.bin.xz
python -m devsecops.openworld_presence dir:rootfs -o names.json --pack openworld-pack.bin    # engine 6, offline
OPENWORLD_PACK=openworld-pack.bin scripts/devsecops_pipeline.sh demo devsecops-demo:local out/ presence-db.json.gz
```

- On 800 spent files it gives engine 5's measured decisions exactly (names, reasons, matched strings, weights;
  `evaluations/pack_equivalence.py`), in 0.03 s per file instead of 0.68 s (median, Go files apart).
- Go files need the source text, which the pack does not have: without `--cache` they are listed as `go-needs-source`,
  not named (17 of the 800 files). Sources outside the pack are `not-indexed`; as they cannot be compared, a close relative
  can be named where the full lookup would stay silent (1 of the 600 presence8 files).
- A name that explains less than a fifth of the file's telling strings is marked `contains`, not `built-from`. On a system
  whose os-release is not `ID=debian`, or is missing, `contains` names are only listed as `similar` hints and stay out of the SBOM
  ([presence8](evaluations/presence8/RESULTS_presence8.md)).
- Without a pack the command runs engine 4 and says so. `scripts/build_openworld_pack.py` rebuilds the file.

### Own implementations of what the third-party tools do (cross-checks, not the main path)

Written from the formats' and tools' reference behaviour, standard library plus pyelftools only. They
run next to the pinned tools and report where the two disagree; the gate still decides on Syft + Grype.
`python -m devsecops <step>` lists every step; `CROSSCHECK=1 scripts/devsecops_pipeline.sh ...` adds them
to a pipeline run as reports under `crosscheck/` (never fatal, never part of the gate; `VULNMATCH_DB` points
at a `vulnmatch fetch` file). Distros other than Debian and Alpine (e.g. the demo's Wolfi base) are
reported as not assessed.

| step | stands in for | what it does | checked so far |
|---|---|---|---|
| `versions` | dpkg / apk-tools ordering | `dpkg --compare-versions` and `apk version -t` orderings (epochs, `~`, revisions; apk suffixes, `-rN`, leading zeros) | against the real tools: hand-written boundary pairs, then 3000 seeded random pairs each, generated after the last fix and never used to change the code: all agree ([fixtures](evaluations/benchmarks/fixtures/versions/README.md)). Pre-registered dpkg measurement: 20,000 stratified pairs of Debian tracker versions against `dpkg --compare-versions` in a pinned Debian 12 container, 20,000 agree, every stratum (epochs, `~`, `+`, leading zeros, native versions) included ([results](evaluations/debmatch/RESULTS_debmatch.md)) |
| `catalog` | Syft (OS + Python catalogers) | dpkg `status` / distroless `status.d`, apk `installed`, Python `dist-info`; Syft's PURL form incl. `upstream=` and `distro=` | development check on three local images (Debian 12 slim, Alpine 3.20, the demo image): the same PURL set as Syft 1.57.2 (106, 14, 48). Not a measurement |
| `vulnmatch` | Grype (distro matching) | Debian Security Tracker and Alpine secdb, matched on the source package with the orderings above; `compare` gives every disagreement with Grype a cause (suppressed by Grype, source mapping, data coverage, data value, interpretation, unexplained), reading Grype's own DB rows from its SQLite file | rules fixed after comparing every Debian 12 record of a frozen Grype DB with the tracker (77,700 rows). Development check on the Debian image: 380 matches in common, 0 Grype-only, 29 ours-only, all with a cause (28 tracker-only rows, i.e. data coverage; 1 suppressed by Grype). No NVD CPE fallback: Grype's `nvd:cpe` matches are out of its scope. Pre-registered agreement measurement on five Debian 12 images not used in development (nginx, postgres 16, node 20 slim, ruby 3.3 slim, php 8.3 cli), Grype with the same frozen DB: under the registered unit (Debian 12 deb matches; TEMP ids and linux / kernel-header cases set apart): 3,090 matches in common, 0 Grype-only, 116 ours-only rows from 10 CVEs absent from the frozen Grype DB, five zlib keys suppressed by Grype's own matcher, 0 unexplained. An agreement analysis, not accuracy: Grype is not ground truth, and the rules were fixed after the record-level comparison with the same DB ([PREREG](evaluations/debmatch/PREREG_debmatch.md), [results](evaluations/debmatch/RESULTS_debmatch.md)) |
| `secrets` | Gitleaks | issuer token formats + one generic high-entropy rule; never outputs a secret (fingerprint + 4 characters); SARIF; allowlist | on this repository: nothing found, as Gitleaks 8.30.1 |

Two checks no standard scanner here makes:

- **`catalog --verify`: does the package database tell the truth?** Syft, Trivy and Grype take the
  dpkg/apk database's word for what is installed. This compares each file the database lists with a
  checksum (dpkg `md5sums`, apk `Z:`, Python `RECORD`) against the bytes on disk. A package whose
  library was replaced after installation (a patched or backdoored `.so`, a vendored rebuild copied over
  the packaged one) keeps its version in every SBOM; here it is `modified`, so its version claim is
  marked as not supported by its files. When the modified file is an ELF, presence's version-string
  patterns say what it is now (zlib, expat, mbedtls), and whether that differs from the release the
  package shipped: "package zlib 1.3.1, the file says 1.2.8" instead of a silent downgrade. Conffiles, `dpkg-divert`, merged-`/usr` symlinks, slim-image
  `path-exclude` (dpkg was observed to apply these globs with `*` crossing `/`), container-runtime files
  and apk symlink checksums are handled so that an untouched image comes out clean (the three local
  images: Debian 106/106 verified; Alpine all verified except `/etc/shadow`, changed at image build and
  reported as `config-changed`). Report only.
- **`loadpath`: what does the entry point actually load?** From the image's Entrypoint/Cmd, the ELF
  closure as `ld.so` would search it (PT_INTERP, DT_NEEDED, RPATH/RUNPATH, `$ORIGIN`, `ld.so.conf`,
  musl's path file), mapped back to packages: `loaded` or `not-seen`. For ordering work only: `dlopen`,
  later `exec` and interpreter imports are invisible, so on a Python image it sees little beyond libc;
  it is most useful for native services.

Not reimplemented: Semgrep (a multi-language parser and rule engine), unblob (dozens of container
formats, safe extraction) and Trivy's IaC rules. Each is a product of its own; rewriting them would
not test anything this repository is about.

**Measured** (pre-registered and frozen before the run; one post-run fix to the scorer, which
crashed on rows without a truth version and changes no metric, is disclosed as Amendment 1;
[PREREG](evaluations/devsecops/PREREG.md), [RESULTS](evaluations/devsecops/RESULTS.md)):

| one of the 12 DB libraries, statically linked into a stripped Debian-built binary (108 targets, 1283 absent decisions) | found | false reports |
|---|---|---|
| Syft 1.57.2 | 0/108 | 0 |
| Trivy 0.77.0 | 0/108 | 0 |
| cve-bin-tool 3.4 | 52/108 | 0 |
| this pipeline (Syft + presence) | 88/108 | 0 |

This is a post-hoc benchmark: the corpus is the one binsbom's pilot already used. The 11 target
libraries of the 108 rows are all in the 12-name presence DB built beforehand (73/108 target
releases are outside its fingerprinted releases). The presence step cannot find a library that is not
in the DB; the control with a static liblzma was not found either. Found libraries
carry no version, so Grype reports no CVE for them. A counterfactual (the true upstream version
and a fixed CPE per library, one frozen Grype DB; not scanner output) illustrates the trade-off:
version matching flags 35/38 affected (binary, CVE) pairs, and also 43/46 that Debian had
backport-fixed and 64/183 whose vulnerable code is not linked.

Drift on 8 constructed source/image pairs (labels written before the builds): 14/14 labelled
differences classified as labelled, 0 unlabelled review items, controls clean (a static library
outside the DB is not seen; a package-owned dynamic zlib is not flagged). A conformance test, not an
accuracy estimate.

**Measured, v1.5** (one attempt, pre-registered and frozen first;
[PREREG_v15](evaluations/devsecops_v15/PREREG_v15.md), [RESULTS_v15](evaluations/devsecops_v15/RESULTS_v15.md)):
- Build records, conformance on 17 purpose-built cases for the Debian 12 scope (normal, unused `-l`, `--gc-sections`,
  LTO, stripped after link, two outputs, copied and own archives, relative path, thin and duplicate-member
  archives, a mix, a path with a space, a truncated map, an out-of-scope Ubuntu 23.04 control, an output with no record):
  17/17 as fixed beforehand, including which outputs are listed as `build record missing`. The gate's
  verdict and its 53 blocking findings were identical with and without build records. No Grype match
  landed on a build-record component in this run (the recorded zlib is Debian's backport-fixed
  revision), so the "matches only warn" rule is covered by the unit test on a recorded Grype run, not
  by this measurement.
- Version hints on measurement A's 116 stripped binaries (post-hoc: the corpus, its truth and the
  cve-bin-tool results were all known when the patterns were written; patterns exist for 3 of the 12
  libraries). Of the 108 target binary-library rows: 26 with a hint, all 26 equal to the true upstream
  release (zlib 12/12, expat 12/12, mbedtls 2/12), 62 found by presence without a hint, 20 not found;
  0 hints on libraries not linked. cve-bin-tool's checkers on the same 108 rows: 50 exact, 2 wrong,
  56 not detected. Coverage differs, so 26/108 vs. 50/108 is a count, not an accuracy comparison. The
  hint is a property for review; it is not used as a version or for CVE matching.

**Demo image** ([demo/](demo/): Flask + a C helper statically linked against zlib), built on each base and scanned by Grype, 2026-12-15:

| runtime base | matches | Critical/High | Critical/High with a fix |
|---|---|---|---|
| Debian `python:3.12-slim` | 401 | 92 | 23 |
| Chainguard `python` (used) | 4 | 0 | 0 |

The static zlib in the helper has no package record and is in neither Syft's nor Grype's output; the
presence step reports it (with no version, so it is never matched to CVEs). On the Debian base it also
found expat statically linked into CPython's `pyexpat` module.

**Firmware: OpenWrt 25.12.6 x86-64** (public image, sha256 pinned in [ci/firmware-demo.json](ci/firmware-demo.json)):

- 1189 Syft components; 0 presence-only libraries (all 171 ELF files are owned by an apk package).
- Grype has no OpenWrt advisory feed: 182 of 253 matchable packages are "coverage unknown", and
  all 5 matches (1 High, 4 Medium/Low) are NVD CPE matches on the upstream version, labelled
  "backport status unknown". The High one still blocks the gate (fail closed); the firmware run
  itself is report-only.
- ELF hardening over 100 files: PIE absent on 31 executables, canary absent on 26 (cross-checked
  with readelf), FORTIFY unknown on 100 (musl leaves no `*_chk` symbols to see).
- Cryptographic constants: SHA-256 K in 6 files, an AES S-box in 1. None in `libmbedcrypto`'s AES:
  mbed TLS builds its AES tables at start-up, which a constant scan cannot see.

## Firmware SBOM (`binsbom`)

An SBOM tool for firmware root filesystems and statically linked binaries,
structured like [Syft](https://github.com/anchore/syft) (source → catalogers →
merge → CycloneDX; [architecture](src/binsbom/ARCHITECTURE.md)), built for the
case Syft and version-string scanners do not cover: **a library compiled into a
vendor binary with no package metadata and often no version string.**

- **Catalogers.** Alpine package DB, ELF `.note.package` (as in Syft), version
  strings on *every* ELF (Syft only runs a classifier on files with the right
  name), code fingerprints of static libraries, and DT_NEEDED dependencies.
  Each finding keeps the cataloger, technique and confidence that produced it.
- **Identify without strings.** Each function of the library, built per release
  and toolchain, is fingerprinted from its relocatable object with relocation
  bytes masked and searched in the target's executable segments. Symbols are not
  used, so stripping does not matter. Read-only tables cover unknown toolchains.
- **Per-CVE code presence.** A CVE becomes `not_affected` (CycloneDX VEX,
  `code_not_present` / `requires_configuration`) only when the function the fix
  changed is provably absent: the DB would recognise it in every in-range
  candidate release, nothing like it is in the code, and no unexplained code in
  the library's range is big enough to be it. An unseen release or toolchain
  leaves such unexplained code, so absence is not claimed there.

**Firmware root filesystem** (Docker-built; [ROOTFS_RESULTS.md](evaluations/binsbom/ROOTFS_RESULTS.md)):

| | Syft 1.57.2 | binsbom |
|---|---|---|
| components found (path + name + version) | 4/9 | 9/9 |
| static mbedTLS / zlib / OpenSSL inside renamed binaries | 0/4 | 4/4 |
| reported where nothing is (libdeflate, xz negatives) | 0 | 0 |
| CVE verdicts with VEX analysis | – (Grype's job) | 10 |

This rootfs favours binsbom: four of its five library binaries use releases that
are in the fingerprint DB. The corpus run below measures the unseen cases.

**Static binary corpus**: 648 binaries (zlib and mbedTLS × 6 releases × 3 toolchains
× 3 apps × 2 link modes × 3 variants) + 12 negatives
([method and full table](evaluations/binsbom/RESULTS.md)):

| | library detected | CVE FP | CVE FN | negatives reported |
|---|---|---|---|---|
| cve-bin-tool 3.4 | 171/648 | 186 | 279 | 0/12 |
| binsbom, release and toolchain in DB | 648/648 | 0 | 0 | 0/12 |
| binsbom, toolchain held out | 540/648 | 485 | 0 | 0/12 |
| binsbom, release held out (216 binaries) | 210/216 | 387 | 0 | – |

FN stays 0 in every condition: when the DB does not know the build, binsbom
falls back to "in triage" instead of declaring code absent. FP is the price of
that, and it is the number to improve.

```sh
PYTHONPATH=src python -m binsbom build-db corpus_out/lib/zlib zlib -o zlib.db.json
PYTHONPATH=src python -m binsbom scan dir:rootfs/ --db zlib.db.json            # table
PYTHONPATH=src python -m binsbom scan tar:fw.tar --db zlib.db.json -o sbom.cdx.json
```

Scope today: fingerprints of the 12 corpus libraries, built from x86_64 objects only. String-based
layers (version hints, open-world identification) read any ELF class, byte order and machine
(tested on synthetic i386/x86_64/arm/aarch64/mips files, no accuracy claimed per architecture).
Linked is not reachable: a linked function the program never calls still counts as present.

**External builds** (Debian-built archives, none of them fingerprinted; pre-registered, truth from
linker maps; [external/RESULTS.md](evaluations/binsbom/external/RESULTS.md)): what transfers is
*library presence*, and only that.

| measure (stripped binaries) | binsbom | cve-bin-tool 3.4 |
|---|---|---|
| target library detected | 88/108 | 52/108 |
| library reported where the linker map has none | 0/1283 | 0/1283 |
| version right when that release is not in the DB | 0/73 | 30/73 |
| fix function judged "linked" when it is | 0/336 | – |

All 11 target libraries are in the DB; a library outside it is not detected at all. 70 of the 88 detections came from read-only data tables, not code. So the per-CVE code-presence
verdicts above hold only for builds in the DB, and the DevSecOps pipeline uses binsbom for presence
only: no version, no CVE.

**Related work** (arXiv preprints, cited as design motivation, not as evidence for this code):
RelicBOM ([2611.41599](https://arxiv.org/abs/2611.41599)) recovers components that are in no reference
(language-model proposals from strings, then a deterministic acceptance step);
[2606.28870](https://arxiv.org/abs/2606.28870) finds binary-similarity references built from real-world
binaries work better than one's own builds, and a library-first two-stage search;
PatchAlign ([2610.25071](https://arxiv.org/abs/2610.25071)) locates patch-relevant code before deciding
patch presence; [2604.21278](https://arxiv.org/abs/2604.21278) shows hidden dependencies and component
variants making scanners and VEX handling disagree.

**Outside the DB** (built): `openworld_presence` addresses the closed-world limit above without a language
model and without sending strings anywhere: with the pack nothing is requested, without it only a source package
name and version from Debian. A name is proposed from the file itself (engine 2: DT_SONAME, then five fixed rules, then any word
of its strings that names a Debian source package, minus words common in 2,000 background packages) and
accepted only by a deterministic overlap with that package's upstream source that excludes the proposing
strings. It is prior art-adjacent to RelicBOM, not a claim of being better.

Pre-registered runs, each once, on fresh Debian 12 amd64 ELF files with upstream sources from the same
snapshot (same-snapshot condition; [presence2](evaluations/presence2/RESULTS_presence2.md),
[presence3](evaluations/presence3/RESULTS_presence3.md), [presence4](evaluations/presence4/RESULTS_presence4.md),
[presence5](evaluations/presence5/RESULTS_presence5.md), [presence6](evaluations/presence6/RESULTS_presence6.md)):

| | files | named | right | accuracy | precision |
|---|---|---|---|---|---|
| engine 1, proposal only (presence2) | 400 | 92 | 41 | 10.25% | 44.6% |
| engine 1 (presence2) | 400 | 46 | 41 | 10.25% | 89.1% |
| engine 1 (presence3 test2) | 400 | 56 | 49 | 12.25% | 87.5% |
| **engine 2** (presence3 test2) | 400 | 174 | 150 | **37.50%** [32.75, 42.00] | **86.2%** |
| cve-bin-tool 3.4, lenient any-of (presence3 test2) | 400 | 28 | 3 | – | – |
| Syft, lenient (presence3 test2) | 400 | 15 | 0 | – | – |
| fingerprint-DB presence, lenient (presence3 test2) | 400 | 3 | 0 | – | – |
| engine 2 (presence4 test3) | 400 | 172 | 155 | 38.75% [33.75, 43.50] | 90.1% |
| **engine 3** (presence4 test3) | 400 | 204 | 190 | **47.50%** [42.50, 52.50] | **93.1%** |
| engine 3 (presence5 test4) | 400 | 210 | 197 | 49.25% [44.50, 54.00] | 93.8% |
| **engine 4** (presence5 test4) | 400 | 241 | 230 | **57.50%** [52.75, 62.00] | **95.4%** |
| engine 4 (presence6 test5) | 400 | 215 | 203 | 50.75% [45.75, 55.75] | 94.4% |
| **engine 5** (presence6 test5) | 400 | 272 | 266 | **66.50%** [61.75, 71.25] | **97.8%** |

- Corroboration keeps the hits and removes most wrong names (engine 1: 51 wrong → 5 in presence2).
- Engine 2 vs engine 1 on the same 400 files: **+25.25 pt accuracy [+21.00, +29.50]** at the same precision;
  it was designed after presence2 and its settings were chosen on a separate dev split (42% there).
- What is left: 226 of 400 files get no name (105 rejected by corroboration, 67 unmapped, 45 no proposal);
  most of the 24 wrong names are a runtime or framework the program is built with (Rcpp, Cython, GHC, OCaml, glibc).
- Engine 3 vs engine 2 on the same 400 files: **+8.75 pt [+6.00, +11.75]**, and no file engine 2 got
  right was lost. Engine 3 adds the names a language runtime requires a module to export (`R_init_`,
  `PyInit_`, `Init_`, `boot_`, GHC's `libHS…` SONAME) and reads Perl XS, Cython and Haskell sources
  (with module names) in the corroboration. Split by ablation: +2.25 pt from the names, +6.50 pt from the
  sources once the names are candidates. Haskell 0 → 20 of 33, Perl XS 0 → 9 of 16; Go/Rust still 0 of 5.
- Engine 4 adds the Go build path with Go string matching, a rule for small sources, and a short table of hosts a
  plugin must not be named after. On the same 400 fresh files it is +8.25 points over engine 3
  [+5.75, +11.00]; 33 files right only under engine 4, none only under engine 3. It is the
  default of the `openworld_presence` command without a pack. It gives the measured decisions on all 500 dev4 and test4
  files. Its Go string background ships as a 1 MB table (`scripts/build_go_background.py`).
- Engine 5 adds a table of the string constants of every Debian source that ships a program or library: a source that
  shares many rare strings with the file is proposed even when the file never names it. On the same 400 fresh files
  it is **+15.75 points** over engine 4 [+12.25, +19.25]: 64 gained, 1 lost. With the true source hidden from it, it names
  something in 7.25% of the files (engine 4: 7.50%; limit set beforehand: 15%). Table and files are from one
  Debian snapshot.
- **Outside Debian** ([presence7](evaluations/presence7/RESULTS_presence7.md), Alpine v3.25, same pack): of 300 files whose project
  Debian also has, 58.0% named correctly [52.3, 63.7], 174 of 175 names right. Of 300 whose project Debian does not
  have, 17.7% got a name anyway [13.3, 22.4], over the 15% limit set beforehand.
- **Engine 6** separates `built-from` from `contains` ([presence8](evaluations/presence8/RESULTS_presence8.md), 600 fresh Alpine files):
  `built-from` 59.0% right [53.7, 64.3], 177 of 177 names, and given to 11.0% of the files whose project Debian lacks
  [7.7, 14.7]: within the limit. This sample was also easier: names of any kind, 13.7% [10.0, 17.7]. Listing every library
  linked into a file was tried too and dropped: 59% of its names were right, 90% needed.
- Engines 2 to 5 share one decision flow (`openworld/core.py`); re-deciding all 2,800 recorded rows of
  presence3/presence4 with it gives 0 differences (`evaluations/openworld_regression.py`). Each round's
  freeze check runs from its git tag (`scripts/verify_frozen.sh`, tags `presence2-frozen` …), since the
  main tree changes after a round.
- The other tools target known products and libraries, so their rows show the gap, not a ranking.

**Not addressed, as for SBOM tools in general**: backported fixes under an upstream version, reachability,
header-only and copied code without strings, lineage confusion between forks, deliberate evasion
(scrubbed strings, forged package records), and generalisation beyond the measured conditions.

**Next** (not built): promoting build records to blocking needs a protected builder, signed package
provenance and section flags read from the archive members, none of which exists yet.

## Repository layout

```text
.github/workflows/   scan (read-only, runs on the PR) and report (trusted, default branch only)
ci/                  trusted configuration: pinned tools, plugins, gate exceptions, drift policy
demo/  examples/     small images the pipeline runs on
scripts/             pipeline entry points, frozen-round checks, table builder
src/devsecops/       pipeline steps, one command each
src/binsbom/         ELF identification (see src/binsbom/ARCHITECTURE.md)
evaluations/         pre-registered measurements with their plans, freezes and results; unit tests in benchmarks/
```

The project began as a host-scanning web app (FastAPI + React). That code is no longer on `main`; its last
version is at the tag `web-app-final`.
