# Pre-registration: DevSecOps pipeline measurements

Status: frozen, not run. Nothing below has been measured. This file, `manifest_a.json`, `name_map.json`,
`syft-catalogers.json`, `pairs/` (sources, Dockerfiles, `labels.json`, `policy.json`), `measure.py` and its
tests are committed together; `FREEZE.json` holds their hashes plus the tool pins, presence DB hash and
the code commit. `measure.py` refuses to run on a corpus file whose hash differs from the manifest.

Rules for the run:
- Every run on the corpus or the pairs counts, including exploratory ones, SBOM generation and failed
  runs. There is one measured run: `measure.py` refuses to run into an output directory that already
  has results, and refuses to run or score if any frozen file (including `src/devsecops`, `src/binsbom`
  and the scorer tests) differs from `FREEZE.json`. A Docker daemon error (exit 125) is retried once.
  The corpus truth (`truth.jsonl`) and the pilot's `scan.jsonl` are hashed too. A Grype scan that exits
  non-zero is counted as a failed scan and listed, never as zero findings. A pair that fails to build
  is listed, including control pairs with no labelled item.
- The Grype DB is downloaded into a Docker volume before freezing; its built time and archive checksum
  are in `FREEZE.json`, and the run refuses to start if the volume holds a different DB.
- Amendments are appended with a date and keep the original primary results next to any new analysis.
  They may add secondary analyses only.
- Done before freezing, and not counted as runs on the measured inputs: capturing Syft's cataloger list
  from the pinned image; a Trivy configuration smoke test on a directory holding a copy of `/bin/true`;
  the cyclonedx-cli diff output format on two hand-written SBOMs; `go mod tidy` to create pair 6's go.sum.

Plan: `plan_devsecops_v1_4.md` §3 (Codex-reviewed). Tool pins: `ci/tools.lock.json` at the commit
that adds this file. Grype DB: the DB in use is recorded (`grype db status`, archive checksum) once,
before the first scan, and reused for every scan in this measurement (`GRYPE_DB_AUTO_UPDATE=false`).

Two questions, measured separately:

- **A. Hidden components.** How many statically linked libraries that have no package record does
  the pipeline surface that standard SBOM tools do not, and at what false-report cost?
- **B. Drift classifier.** On source/image pairs whose differences are labelled before they are
  built, does `drift.py` put each difference in the labelled class, and how many static-link review
  items does a plain SBOM diff miss?

The demo app and the OpenWrt run are demonstrations, not measurements. No number from them is cited
as accuracy.

---

## A. Hidden components (post-hoc on the external Debian corpus)

**Status of the data.** This corpus (`evaluations/binsbom/external/`, Debian bullseye/trixie builds;
truth from linker maps in `truth.jsonl`) was used for the binsbom pilot (`RESULTS.md`), so binsbom's
behaviour on it is known. This is a **post-hoc benchmark of the other tools on the same data, not an
independent test of binsbom**, and is reported under that name. Claims stay limited to this stripped
Debian corpus and the 12 DB libraries.

**Inclusion and units** (`manifest_a.json`, with the sha256 of every binary): the pilot's 119 truth rows
minus the 3 release-day json-c rows the pilot dropped as duplicates = **116 binaries**, `stripped`
variant. Two units, reported separately:
- **target rows** (108): binaries built around one DB library; the unit of recall and version accuracy.
- **library decisions** (116 × 12 = 1392: 109 positive, 1283 negative): every binary × every DB library
  name; the unit of precision and false reports.

**Input placement.** Each binary is copied alone into an empty directory as `/in/<caller>` (its name
without the variant suffix), with no package database.

**Tools** (exact argv, environment, network and cataloger selection in `name_map.json` → `tools`):

| column | run |
|---|---|
| Syft 1.57.2 | `dir:/in`, default directory catalogers (`syft-catalogers.json`), no network |
| Trivy 0.77.0 | `fs --format cyclonedx --scanners license --offline-scan`, inventory only, no network |
| cve-bin-tool 3.4 | **reused** from the pilot's `scan.jsonl` (`baseline`, stripped); not re-run |
| pipeline | `devsecops.presence` (presence DB, sha256 in `ci/presence-db.sha256`) + `devsecops.merge` with the Syft SBOM |

Stated in advance: Syft's binary classifiers only run on files with specific names (e.g. `**/zstd`),
and Trivy analyses Go/Rust binaries, so both are expected to report close to none of these C
libraries. If they report more, that is reported as found.

**Mapping** (`name_map.json`, fixed before any output was seen): one alias table for every tool, a
version normalisation rule, and nothing tool-specific.

**Metrics**
1. Recall: target library reported / 108.
2. Precision: TP / (TP + FP) over library decisions; false-report rate FP / 1283; binaries with ≥ 1
   false report / 116. Per-binary outcomes are kept in the raw output.
3. Version (target rows): exact / truth in a set / wrong / reported without a version / not detected.
   Presence components have no version by design and land in "no version".
4. CVE output: Grype with one recorded DB on each tool's own SBOM (Syft, Trivy, pipeline). For each
   target row: the set of vulnerability IDs Grype matched to a component that maps to the target
   library (including Grype's related IDs), deduplicated per binary, then split by the pilot's truth
   label (Affected / Fixed / Not Present / Not Affected). Unknown-truth pairs are counted on their own
   and never enter a rate. cve-bin-tool produces no SBOM, so it is **not** in this comparison; its pilot
   alert rates stay as published in `RESULTS.md`. Presence components produce nothing here by construction.
5. **Truth-version counterfactual under frozen Grype (not scanner output):** for target rows, one
   component `pkg:generic/<library>@<truth version>` with exactly the CPE in `name_map.json`
   (vendor:product from the pilot's CVE metadata), scored as in 4. It shows what a correct version
   would yield with this Grype DB; it is not an upper bound on anything.

---

## B. Drift classifier on constructed pairs (conformance test)

**What it can show.** The pairs are built around differences the classifier is designed for, using
libraries in the presence DB. This is a designed-case conformance test: it shows whether `drift.py`
classifies these cases as intended. It does not measure accuracy on real projects or superiority.

**Pairs** (`pairs/<n>/`: source, Dockerfile with every base image pinned by digest, `policy.json`,
`labels.json`). Apt packages in build stages come from snapshot.debian.org at 2026-12-15T00:00Z
(bookworm + bookworm-security) and the installed versions are printed into the build log; PyPI
packages are pinned by version and sha256 (`--require-hashes`; pair 3's second install reads
`extra.lock`, a name Syft's requirements cataloger does not read); Go modules are fixed
by `go.sum`. Builds run with `--no-cache --progress=plain`; the logs are kept.

| pair | constructed difference |
|---|---|
| 1 python-control | pinned requirements installed as-is |
| 2 dev-only | `requirements-dev.txt` (pytest, iniconfig, pluggy) not installed; the pair's policy declares them dev |
| 3 version-mismatch | Dockerfile installs requests 2.32.3; `requirements.txt` pins 2.31.0 |
| 4 static-zlib | C helper `-static -lz`, distroless runtime |
| 5 static-mbedtls | C helper `-static -lmbedcrypto`, distroless runtime |
| 6 go | Go binary with one module dependency, distroless runtime |
| 7 control | static liblzma: a library outside the presence DB |
| 8 control | helper dynamically linked to the runtime's own `libz.so.1` |

**Labels** (`labels.json`), all written before any build:
- `constructed`: each expected entry by exact identity (PURL without version), class, versions where
  they matter and, for static-linked entries, the file. These are the **primary** items. Pairs 1–3 also
  label CPython's bundled expat in `pyexpat`, which was known before freezing from the demo run; it is
  marked `known_before`. Pair 6's main-module entry is marked `uncertain_before_run`.
  Pairs 1–3 also label pip's six vendored Windows launchers, which Syft reports without a package
  URL (`unresolved`, by name and count; known before freezing from the demo run).
- `rules` (secondary): deterministic predicates for bulk classes only (Debian packages → base-os,
  policy-listed packages → expected, the interpreter → artifact-only). There is no blanket rule for
  components without a package URL: an unforeseen one is a false review item.
- `must_not`: entries that must not appear (e.g. no static-linked entry in the controls).
- Pair 7 lists liblzma under `undetectable_by_design`: reported as a known blind spot, not as a miss.

**Scoring** (`measure.py score_b_pair`, tested in `evaluations/benchmarks/test_measure.py`):
1. Primary: constructed items whose `drift.py` entry has the labelled class, and the labelled versions
   and count where given, n/d, every miss listed. A pair that fails to build or scan keeps its
   labelled items in the denominator as misses.
2. Every review-class entry (static-linked, version-mismatch, artifact-only, source-only, unresolved)
   not matched by a constructed label or a rule is a **false review item**. No adjudication after the run.
3. `must_not` violations.
4. Two baselines, so that detection and classification are not confounded:
   - **classification value**: `cyclonedx-cli diff --component-versions` on the same source SBOM and the
     same augmented artifact SBOM `drift.py` gets;
   - **detection value**: the same diff on the Syft-only artifact SBOM (no presence step).
   A labelled item is "surfaced" by a diff when the diff's group for the component's name has a
   non-empty added or removed list. Surfacing is not classification: the diff output has no classes.

---

## Not claimed

Population recall, general static-link detection, vulnerability accuracy, exploitability, or drift
accuracy on real projects. CVE counts are scanner yield under one Grype DB. Not measured at all:
function-level patch presence (the pilot: 0/336), versions outside the DB (0/73), the CBOM prototype
(stays experimental), ELF hardening beyond the readelf spot check, runtime reachability.

## Outputs

`evaluations/devsecops/RESULTS.md`, written by `measure.py score`; raw outputs kept outside git
(paths in RESULTS.md) except the summary tables. Every input is built in Docker from public sources;
no host data.

---

## Amendment 1 (2026-12-16, after both runs, before any scoring output)

`measure.py score` crashed (KeyError) on the 8 negative-control binaries, which have no truth
`version` field. One expression changed from `[...]["version"]` to `.get("version")`; nothing else.
Version accuracy is computed only for target rows, so no metric changes. This is a deviation from
the rule above that amendments add secondary analyses only: it repairs the primary scorer, without
changing what it computes. measure.py sha256
8f1f2a87e1c60f6ad8ee1d91fc39debd5e8cc423602d5d88cce40df508fce3d2 → 4ac970ce45d4329de87e3e703145f1d65cb9e86d6ccc3993988e46b89209500a. FREEZE.json is updated for measure.py and for this file (PREREG.md, because of this amendment); the
original hashes are kept under `amendments`.
