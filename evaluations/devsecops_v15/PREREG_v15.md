# Pre-registration v1.5: build records and version hints

Status: **draft rev1, not frozen, not run.** Nothing below has been measured. Plan:
`plan_devsecops_v1_5.md` rev3a §8-4, amended in rev3b (below). This package is separate from
`evaluations/devsecops/`, which is not modified (its PREREG, FREEZE, manifest and results stay as
committed in `ccde044`).

- **M1. Build-record conformance.** On outputs built for this purpose, does the build-record step
  produce the outcome fixed in `m1/expected.json` for each case, and does adding build records leave the
  gate's verdict unchanged? A conformance table (expected vs. observed), not a precision or recall figure.
- **M2. Version hints, post-hoc descriptive statistics** on the 116 stripped Debian binaries of
  measurement A. The corpus, its truth and the cve-bin-tool baseline on it were known before the
  version patterns were written. RESULTS_v15 says this in its first line. No population accuracy,
  recall or unseen-library claim.

**Plan amendment rev3b** (needs the owner's approval with this file): §8-4 listed thin archives and
duplicate member names as out of scope. The code review of the implementation required handling them
(they now make a record `parse-ambiguous`), so M1 includes `thin`, `dup-members`, `mixed` and
`space-path`. Still out of scope: partial removal, `--whole-archive`, tampered archives, objcopy variants.

## Run rules (both questions)

- **One run root**, fixed now: `~/work/devsecops_v15_run/` (outside the repository). Before any measured
  input is opened, the runner atomically creates `attempts.jsonl` in it (O_EXCL on first use) and
  appends one line per attempt: start time, code commit, FREEZE_v15 sha256, command. Every attempt is
  kept and reported, failed ones included. Each attempt writes to `attempt-<n>/`; the runner refuses
  an `attempt-<n>` that exists. Only a Docker daemon error (exit 125) allows one more attempt; any
  other failure ends the measurement and is reported as failed.
- When an attempt finishes, the runner hashes every raw output into `attempt-<n>/raw_manifest.json`
  and appends that manifest's sha256 to `attempts.jsonl`. The scorer reads only files listed in the
  manifest, verifies each hash, and scores only the last attempt allowed by the rules above.
- The runner refuses to start, and the scorer to score, if any frozen file differs from
  `FREEZE_v15.json`: this file, `m1/` (Dockerfile, sources, `expected.json`), the runner, the scorer and
  its tests, `src/devsecops/**`, `src/binsbom/**`, `scripts/buildinfo_wrap.sh`, `ci/tools.lock.json`,
  `evaluations/binsbom/external/score_pilot.py`, the twelve `evaluations/binsbom/corpus/libs/*/lib.sh`,
  `evaluations/devsecops/measure.py`, `ci/gate-ignores.json` (it changes gate verdicts), and the presence DB
  file. A failing gate verdict (exit 1 with its JSON written) is a result, not a run failure; both gates
  always run.
- Python environment: the runner records `pip freeze` of its interpreter at freeze time
  (`pyelftools`, `packageurl-python` and every other package, exact versions) and refuses to run under
  a different set.
- M2 refuses a corpus file whose sha256 differs from `evaluations/devsecops/manifest_a.json` (that
  file's committed sha256 is in FREEZE_v15; it is referenced, not copied).
- Grype (M1): the frozen DB of measurement A (built 2026-12-15T06:25:18Z, schema v6.1.10, archive
  sha256:12fa62a9…204e164f), in volume `grype-db-measure`; `GRYPE_DB_AUTO_UPDATE=false`,
  `GRYPE_CHECK_FOR_APP_UPDATE=false`, `--network none`. The runner refuses a volume whose `db status`
  built time or schema differs.
- **A change to the version patterns, the oracle or the scorer after any attempt is not an amendment:**
  it is a new, separately numbered pre-registration and freeze (v15b, …), reported next to this one.
  Amendments to this file may only add secondary analyses and keep the original results.

---

## M1. Build-record conformance

**Inputs** (`m1/`, frozen): one Dockerfile and C sources. Build stage `debian@sha256:e67eeead…ce0e`
(Debian 12), apt from `snapshot.debian.org/archive/{debian,debian-security}/20261215T000000Z`, GNU ld
2.40. Every source file prints a string literal containing its case name, so **every output has a
distinct sha256**; the runner asserts this before scoring (a collision ends the run as failed),
because `buildinfo.attach()` joins records to files by sha256. Each case is a separate link with its
own bundle; `broken-map` is its own link whose bundle the runner truncates. A second stage from
`ubuntu:23.04` (pinned by digest in the Dockerfile; GNU ld 2.40, verified before freezing) builds
`not-debian12`: its compiler, libc and userland differ too, but the only *scope discriminator* that
changes is the observed OS ID/version (`load_record()` checks the linker first, then the OS, before
parsing the map, and the linker is GNU ld 2.40 in both stages). `no-record` is linked without
the wrapper. The runtime image holds each output at `/usr/local/bin/<case>`.

**Implementation**: `run_v15.py` (`freeze`, `run`, `score`), tests in `test_run_v15.py`
(`PYTHONPATH=src pytest evaluations/devsecops_v15`), run with the frozen interpreter.

**Orchestration** (the runner runs these stages itself, with the same modules and arguments as
`scripts/devsecops_pipeline.sh`, because the script updates the Grype DB over the network and parses
the bundles right after exporting them):
1. `docker build` the runtime image; `docker build --target buildinfo --output` the bundles into
   `attempt-<n>/buildinfo/`; truncate the `broken-map` bundle's map 40 bytes after the
   `Linker script and memory map` header.
2. Syft (image) → `syft.cdx.json`; `docker export` → rootfs; `devsecops.presence` → `presence.json`.
3. `devsecops.buildinfo attempt-<n>/buildinfo tar:rootfs --expect /usr/local/bin/<case>` for **all 17
   cases** → `buildinfo.json`.
4. Two merges: `merge syft presence --build buildinfo.json` → `with.cdx.json`;
   `merge syft presence` → `without.cdx.json`. Each goes through the same Grype-subset step as the
   pipeline and its own Grype scan (frozen DB) → `with.grype.json`, `without.grype.json`.
5. `gate with.grype.json --sbom with.cdx.json` and `gate without.grype.json --sbom without.cdx.json`.

**Oracle** = `m1/expected.json`, fixed now: per case, `attach_state`, record `status` and
`parse_status`, the exact list of (archive, status, owner status) inputs, and the exact component PURLs
attached to `/usr/local/bin/<case>`; the exact `build_record_missing` list (an expected output is
missing whenever no `ok` record attaches to it: stripped, ambiguous, not-assessed and unrecorded
cases); unique output hashes. Archives that the map loads without taking a member do not appear in
`inputs`; an unexpected input is a mismatch. For `not-debian12`, the reason must start with
`build stage observed as ubuntu`.

**Gate invariance**, fixed now: between the two gate runs of step 5, pass/fail and the set of blocking
(CVE, package, version) must be identical. In the `with` run, every match whose component carries
`devsecops:origin=build-record` must be in `warn`. Reported: both verdicts, the two blocking sets, the
count of build-record matches and how many were in `warn`.

**Observed only, not scored**, as context in the same table: whether Syft lists zlib for the file,
whether presence reports zlib in it, and presence's version-hint status.

**Report**: one row per case, expected vs. observed per field, match yes/no; totals = cases fully
matching / 17, plus the `build_record_missing` comparison and the invariance result. Not called accuracy.

---

## M2. Version hints on the measurement-A corpus

**Units** (`manifest_a.json`): 116 binaries (stripped variant), of which 108 target rows and 8 controls;
116 × 12 = 1392 library decisions. Truth version = `truth.jsonl` `version` (upstream, Debian revision
removed) for the target library only. A non-target library in a binary's linker map has no truth version.

**Run.** For each binary, `devsecops.presence.scan` with the frozen presence DB on a copy of the
binary, as the pipeline calls it. Recorded per library found: hint status (`hint` / `conflicting
hints` / `no hint`), hint version, evidence (section, offset, excerpt). Hints exist only on presence
components, so a library presence does not find has no hint.

**Definitions.**
- *Exact*: status `hint` and version equal to the truth upstream version, after measurement A's
  `norm_version`. *Wrong*: status `hint`, different version. `conflicting hints` is its own category,
  never exact. *No hint*: presence found the library, status `no hint`. *Presence miss*: presence did
  not report the target library.
- *Outside the DB*: the truth version is not in the pilot's configured DB-version set for that library
  (`score_pilot.db_versions()`, i.e. the `VERSIONS=` line of each `corpus/libs/<lib>/lib.sh`, frozen).
  The scorer stops if this does not give 73 of 108 rows.
- *Baseline*: "cve-bin-tool 3.4 checkers (pilot run, reused)", read from `scan.jsonl` (stripped
  variant) and categorised by measurement A's own `score_a()` (imported from the unchanged
  `evaluations/devsecops/measure.py`, frozen): exact = the reported set is exactly {truth}; set contains
  truth; wrong; not detected. The scorer stops
  unless it reproduces exact 50 / wrong 2 / not detected 56 on 108 rows and 30 / 2 / 41 on the 73.
- *False hint*: a hint (or conflicting hints) on a library that is not in the binary's linker map
  (`libraries_in_map` in `manifest_a.json`).
- *Misattributed hint*: a hint on library L whose evidence run also matches a frozen pattern of a
  different library in `version_strings.json`. The scorer re-extracts the full printable run at the
  recorded evidence offset from the scanned copy (same run definition as `presence._RUN`), checks its
  sha256 against `evidence.run_sha256` (a mismatch is reported as an error, not counted), and applies
  every other library's patterns with the same `.match()` call as `version_hint()`.

**Tables** (fixed now; each with its denominator):
1. 116 binaries. Rows and denominators: binaries with ≥1 `hint` or `conflicting hints` / 116;
   presence findings (binary × library reported by presence) by hint status / all presence findings;
   false hints / all `hint` + `conflicting hints` findings; misattributed hints / all `hint` findings
   (single version, with evidence).
2. 108 target rows, end to end: exact / wrong / conflicting / no hint / presence miss (sum 108).
3. Table 2 restricted to rows where presence detected the target library.
4. The 73 rows outside the DB: hint exact / wrong / conflicting / no hint / presence miss, next to the
   baseline's exact / wrong / not detected on the same rows.
5. All 108 rows: same columns, hint vs. baseline.
6. Per library (12 rows; libraries with no target row shown with 0): target rows, exact, wrong,
   conflicting, no hint, presence miss.
7. All 1392 decisions: hints on the target library / on a non-target library in the map (version
   unknown, not evaluable) / on a library not in the map (false). The 8 controls listed separately,
   including the control whose map genuinely contains zlib.
8. Target-component exactness: exact / (exact + wrong + conflicting) over target rows with any hint.

**Wording in RESULTS_v15.** First line: the corpus, truth and baseline were known before the patterns
were written. Next to every hint table: "An upstream version string is a hint about the source release.
It does not show the distro revision, backports, or whether a vulnerable function is present; in
measurement A, assuming the right upstream version, 43 of 46 backport-fixed pairs and 64 of 183 pairs
without the vulnerable code still matched. Hints are not used for CVE matching."

---

## Freeze contents (`FREEZE_v15.json`)

sha256 of every frozen file listed above; the code commit; the run root; tool pins (from
`ci/tools.lock.json`); the Python environment (`pip freeze`); the presence DB sha256; the Grype DB
build time, schema and archive checksum; the sha256 of `evaluations/devsecops/manifest_a.json`,
`evaluations/binsbom/external/truth.jsonl` and `scan.jsonl` (referenced, unchanged); the baseline
row-mapping hash used in tables 4 and 5.
