# The pipeline step by step

Standard tools do the scanning; each runs from an image pinned by digest
([ci/tools.lock.json](../ci/tools.lock.json)): Syft (SBOM), Grype (SCA), Semgrep CE (SAST),
Gitleaks (secrets), Trivy (IaC config), unblob (firmware extraction). What this repository adds
is around them, for the artifact that actually ships rather than the source tree:

| step | what it adds |
|---|---|
| `buildinfo` | for outputs this repository builds: the GNU ld map says which Debian static archives the linker took members from; `dpkg` names the source package and version (Debian 12, GNU ld 2.40 only). The record is written inside the build, so it is **self-reported and review-only**: it does not prove package or distro provenance, the map extent is not proof that the code is in the final file, and Grype matches on it are warnings that never change the gate. Attached to a shipped file only when the bytes are identical. A map that is truncated or names another output, a thin archive, or duplicate member names make the record `parse-ambiguous` (no component). Outputs listed in `BUILDINFO_EXPECT` are reported as `build record missing` when no record attaches, including when the Dockerfile has no `buildinfo` stage at all |
| `presence` | static libraries inside ELF files that have no package record (binsbom), as CycloneDX components **with no version and no CVE**: binsbom's version results did not transfer to external builds ([measurements](MEASUREMENTS.md)). It runs on every ELF file, whether or not a build record exists (both findings are kept; a build record names the same library through a pre-registered source-package table), and it only knows the 12 libraries in its DB. A release read from a version string (library name or a registered alias and the release in one string, e.g. zlib's ` deflate 1.2.13 Copyright …`) is added as a property, never as the version: a distro build keeps the upstream string after backporting fixes (Debian's `1.2.13.dfsg-1+deb12u1` still says `1.2.13`), so matching CVEs on it would report fixed bugs |
| `openworld_presence` | names what built an ELF file, with **no hand-made list**: from what the file says about itself (DT_SONAME, source paths, banners, copyright lines, error prefixes, user agents, words naming a Debian package), maps the name to a Debian source package by rule only, and accepts it only when the upstream source of that package contains other literals found in the file — never the strings that proposed the name. With the [open-world pack](../README.md#open-world-pack) it also looks the file's strings up in a table generated from 21,079 Debian sources and says whether the file is `built-from` the named project or only `contains` its code (engine 6). Same contract as `presence` (no version, kept away from Grype). Offline unless `--fetch` (HTTPS to Debian only, signed indexes, sha256-checked). In the pipeline it runs with `OPENWORLD_PACK`, or with a prepared offline cache (`OPENWORLD_CACHE`, `OPENWORLD_SNAPSHOT`, `OPENWORLD_KEYRING`, optional `OPENWORLD_DF`; engine 4); merge then adds its names without a version and records `openworld: assessed`, otherwise `not assessed`. Pre-registered measurements: [presence2](../evaluations/presence2/RESULTS_presence2.md), [presence3](../evaluations/presence3/RESULTS_presence3.md), [presence4](../evaluations/presence4/RESULTS_presence4.md), [presence5](../evaluations/presence5/RESULTS_presence5.md), [presence6](../evaluations/presence6/RESULTS_presence6.md), [presence7](../evaluations/presence7/RESULTS_presence7.md), [presence8](../evaluations/presence8/RESULTS_presence8.md) |
| `merge` | Syft SBOM + presence + build records; every version labelled with its provenance (package metadata / read from a binary / self-reported build record / unknown), always derived here: provenance labels already present in the input are dropped; every versioned component except presence findings and crypto assets goes to Grype |
| `drift` | source SBOM vs shipped-image SBOM by exact PURL (version dropped only): static-linked, base OS, expected, artifact-only, source-only, version mismatch, unresolved. Never joins by name |
| `gate` | Critical/High on package-metadata versions block, whatever the fix state; matches on versions read from a binary, from a self-reported build record, or of unknown provenance warn instead (an explicit list; any other or missing provenance keeps blocking). Reports lookup coverage in tiers (not assessed / coverage unknown / no match / matched), so that zero matches is not read as "no vulnerabilities" |
| `elf_hardening` | NX, PIE, RELRO, canary, FORTIFY as present / absent / **unknown** / n/a, reading PT_DYNAMIC so sstripped firmware binaries still work |
| `firmware` | unblob → root file system → the steps above + certificates/keys + Gitleaks. Extraction runs in a container with no network and capped CPU, memory, disk and depth; the later analyzers only read the extracted files (Syft, Grype, Gitleaks in containers without network, the Python steps on the runner) and execute nothing from the image |
| `crypto_inventory` | **experimental, not measured**: AES/DES/SHA-256 constant tables as CycloneDX `cryptographic-asset` |
| `plugins` | one config entry per analyzer, run in a pinned container with a time budget; a status envelope (ok / failed / timeout / skipped) so "not analysed" is never shown as "nothing found"; SARIF and CycloneDX outputs validated against the official schemas |

CI is split by trust ([devsecops-scan](../.github/workflows/devsecops-scan.yml) /
[devsecops-report](../.github/workflows/devsecops-report.yml)): the scan runs on `pull_request` with a read-only
token and the base commit's analysis code; publishing (SARIF upload, PR comment) happens in a
`workflow_run` job that GitHub always takes from the default branch, never checks out PR code, and
recomputes the gate itself. A PR can still falsify its own scan; the trusted record is the scan of `main`.

```sh
scripts/devsecops_pipeline.sh demo devsecops-demo:local out/ presence-db.json.gz     # source + image
BUILDINFO_EXPECT=/usr/local/bin/helper \
  scripts/devsecops_pipeline.sh examples/static-c static-c:local out/sc presence-db.json.gz  # with a build record
scripts/firmware_pipeline.sh openwrt.img.gz out/fw presence-db.json.gz               # firmware image
```

## Own implementations of what the third-party tools do (cross-checks, not the main path)

Written from the formats' and tools' reference behaviour, standard library plus pyelftools only. They
run next to the pinned tools and report where the two disagree; the gate still decides on Syft + Grype.
`python -m devsecops <step>` lists every step; `CROSSCHECK=1 scripts/devsecops_pipeline.sh ...` adds them
to a pipeline run as reports under `crosscheck/` (never fatal, never part of the gate; `VULNMATCH_DB` points
at a `vulnmatch fetch` file). Distros other than Debian and Alpine (e.g. the demo's Wolfi base) are
reported as not assessed.

| step | stands in for | what it does | checked so far |
|---|---|---|---|
| `versions` | dpkg / apk-tools ordering | `dpkg --compare-versions` and `apk version -t` orderings (epochs, `~`, revisions; apk suffixes, `-rN`, leading zeros) | against the real tools: hand-written boundary pairs, then 3000 seeded random pairs each, generated after the last fix and never used to change the code: all agree ([fixtures](../evaluations/benchmarks/fixtures/versions/README.md)). Pre-registered dpkg measurement: 20,000 stratified pairs of Debian tracker versions against `dpkg --compare-versions` in a pinned Debian 12 container, 20,000 agree, every stratum (epochs, `~`, `+`, leading zeros, native versions) included ([results](../evaluations/debmatch/RESULTS_debmatch.md)) |
| `catalog` | Syft (OS + Python catalogers) | dpkg `status` / distroless `status.d`, apk `installed`, Python `dist-info`; Syft's PURL form incl. `upstream=` and `distro=` | development check on three local images (Debian 12 slim, Alpine 3.20, the demo image): the same PURL set as Syft 1.57.2 (106, 14, 48). Not a measurement |
| `vulnmatch` | Grype (distro matching) | Debian Security Tracker and Alpine secdb, matched on the source package with the orderings above; `compare` gives every disagreement with Grype a cause (suppressed by Grype, source mapping, data coverage, data value, interpretation, unexplained), reading Grype's own DB rows from its SQLite file | rules fixed after comparing every Debian 12 record of a frozen Grype DB with the tracker (77,700 rows). Development check on the Debian image: 380 matches in common, 0 Grype-only, 29 ours-only, all with a cause (28 tracker-only rows, i.e. data coverage; 1 suppressed by Grype). No NVD CPE fallback: Grype's `nvd:cpe` matches are out of its scope. Pre-registered agreement measurement on five Debian 12 images not used in development (nginx, postgres 16, node 20 slim, ruby 3.3 slim, php 8.3 cli), Grype with the same frozen DB: under the registered unit (Debian 12 deb matches; TEMP ids and linux / kernel-header cases set apart): 3,090 matches in common, 0 Grype-only, 116 ours-only rows from 10 CVEs absent from the frozen Grype DB, five zlib keys suppressed by Grype's own matcher, 0 unexplained. An agreement analysis, not accuracy: Grype is not ground truth, and the rules were fixed after the record-level comparison with the same DB ([PREREG](../evaluations/debmatch/PREREG_debmatch.md), [results](../evaluations/debmatch/RESULTS_debmatch.md)) |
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

## Limits and next steps

**Not addressed, as for SBOM tools in general**: backported fixes under an upstream version, reachability,
header-only and copied code without strings, lineage confusion between forks, deliberate evasion
(scrubbed strings, forged package records), and generalisation beyond the measured conditions.

**Next** (not built): promoting build records to blocking needs a protected builder, signed package
provenance and section flags read from the archive members, none of which exists yet.
