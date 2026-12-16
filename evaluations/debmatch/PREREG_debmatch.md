# Pre-registration: Debian 12 matcher (vulnmatch) — version ordering and agreement with Grype

Status: **draft, not frozen, not run.** Plan: `plan_debian_matcher_v1.md` rev3 (outside the repository),
reviewed by an auditor (rev1), re-checked against the full frozen Grype DB (rev2), by a critic (rev3),
and this package by a critic (Go) and Codex (No-go → all findings applied, rev4; see the plan §10).
Implementation under test: `src/devsecops/vulnmatch.py` (Debian path `_match_deb`, `compare`, `_cause`)
and `src/devsecops/versions.py` (`dpkg_compare`).

- **Q1. dpkg version ordering.** On version pairs drawn from the Debian tracker, how often does
  `versions.dpkg_compare` give the same relation (<, =, >, or rejected) as `dpkg --compare-versions` in a
  pinned Debian 12 container? dpkg is the truth here, so this is an accuracy figure for the ordering only.
- **Q2. Agreement with Grype** on five Debian 12 images not used in development: for the same Syft SBOM,
  which (binary package, version, vulnerability id) matches do both report, which only one, and why
  (pre-registered causes). Grype is **not** ground truth: this is an agreement analysis, not accuracy.

## Disclosures (fixed now; RESULTS repeats them)

1. The matching rules were fixed **after** comparing every Debian 12 record of the same frozen Grype DB
   (77,700 rows) with the tracker snapshot (78,724 bookworm entries). The five images only select
   package/version combinations from that already-inspected record set, so Q2 is a locked descriptive
   agreement study on images not used in development: not an independent validation of the rules, and
   data-level agreement is not claimed.
2. A pre-freeze dry run of the Q1 oracle compared the **first 300 sampled pairs** (all agreed) to check
   the container mechanics. RESULTS gives sampled-pair agreement with and without those 300.
3. The edge pairs (`evaluations/benchmarks/fixtures/versions/dpkg_edge.txt`, 1,225) were written and
   used during development; the apk ordering was corrected against them. They are reported apart.
   The 3,000-pair `dpkg_random.txt` check (seeded generator, not tracker versions) runs in the unit tests
   and passed; it did not lead to any change of the dpkg code.
4. **Image set amended from the plan**: the plan listed `debian:12-slim` and `python:3.12-slim-bookworm`.
   The first is the same tag as the development image (`e67eeead…`), the second was used for a
   development cross-check. Both are replaced by `ruby:3.3-slim-bookworm` and `php:8.3-cli-bookworm`
   before anything was pulled for measurement. No other candidate image was resolved or inspected.
5. Dry runs of the Q2 mechanics used only the development image `debian@sha256:e67eeead…`.
6. TEMP ids and the `linux` source are set apart in the registered table after their size was known
   (879 TEMP entries; 23,635 `linux` entries). A sensitivity table that includes both is registered too.

## Run rules

- **One run root**, fixed now: `~/work/debmatch_run/` (outside the repository). The attempt is
  allocated and its start line written to `attempts.jsonl` (created atomically, O_EXCL) **before anything
  but the ledger is opened**; everything after that, the freeze check first, runs inside one
  try/finally that always writes the raw manifest and the end line, so a failed preflight is a failed,
  reported attempt (a Docker daemon error in the preflight counts as exit 125). One line per attempt
  start/end (time, command, exit, manifest sha256; the FREEZE sha256 goes into the attempt's run.log).
  A failed attempt is reported by the scorer without a freeze check; a successful one is scored only if
  the freeze check passes. Every attempt is kept and reported, failed ones
  included. Each attempt writes `attempt-<n>/`; an existing one is refused. Only a Docker daemon error
  (exit 125) allows one more attempt; any other failure ends the measurement and is reported as failed.
- When an attempt finishes, every raw output is hashed into `attempt-<n>/raw_manifest.json` and that
  manifest's sha256 appended to `attempts.jsonl`. The scorer reads only listed files, after checking
  each hash, and only the last attempt the rules allow.
- The runner refuses to start, and the scorer to score, if anything differs from `FREEZE_debmatch.json`:
  sha256 of this file, `run_debmatch.py`, `test_run_debmatch.py`, `vulnmatch.py`, `versions.py`,
  `cdx.py`, `jsonio.py`, `labels.py`, `src/devsecops/__init__.py`, `ci/tools.lock.json`, `dpkg_edge.txt`;
  the tracker snapshot sha256 (`~/work/external_out/debian_tracker.json`, `071bc08d…`); the Python
  environment (`pip freeze`); the tool images (Syft 1.57.2, Grype 0.122.1, from `ci/tools.lock.json`);
  the oracle image `debian@sha256:e67eeead…ce0e`; the query image `python@sha256:44cf1793…`; the five
  measured image digests (pulled once at freeze, nothing scanned then); the seed and the sha256 of the
  generated pair list; the Grype DB (`grype-db-measure`, built 2026-12-15T06:25:18Z, schema v6.1.10,
  archive checksum as recorded) **and the SQLite file itself**: its sha256 and its Debian 12 row counts
  (unique (package, id) keys and raw rows, which must be equal) are frozen and re-checked when the
  attempt reads it.
- All tool containers run with `--network none`; Grype with `GRYPE_DB_AUTO_UPDATE=false`.
- **A change to the matcher, the ordering code, the causes or the scorer after any attempt is not an
  amendment:** it is a new, separately numbered pre-registration and freeze, reported next to this one.
  Amendments may only add secondary analyses and keep the original results.
- Privacy: only public images; nothing on the host is scanned.

---

## Q1. dpkg version ordering

**Pool**: every string in `releases.bookworm.repositories.*` and `releases.bookworm.fixed_version` of the
tracker snapshot, without whitespace, deduplicated, sorted (12,488 strings at plan time).

**Tags** per version (`run_debmatch.tags`): `epoch` (has `:`), `tilde` (`~`), `plus` (`+`), `lead0`
(a `0` followed by a digit at the start of a numeric run, epoch removed), `norev` (no `-` after the
epoch), `none` (no other tag).

**Pairs** (`make_pairs`, seed 20270109): for each of the 21 unordered tag strata, up to 500 ordered pairs
(a ≠ b) with one version in each tag. When |pool 1| × |pool 2| ≤ 2,000 (counted before removing a = b),
all candidate pairs with a ≠ b are enumerated and shuffled and the first 500 not already chosen are taken; otherwise 500
random draws (at most 25,000 tries). Order of a/b random; then
uniform random pairs from the whole pool until 20,000 unique pairs. Then the 1,225 edge pairs.

**Truth**: in the oracle container, `dpkg --compare-versions a lt b` (exit 0 → `<`; exit other than 0/1
→ `E`), else `eq` (→ `=`), else `>`; one shell loop over a read-only pair file, no network. The dpkg
version is recorded. **Ours**: `dpkg_compare(a, b)` sign, `ValueError` → `E`.

**Report**: agreement n/N on the 20,000 sampled pairs; the same without the first 300 (disclosure 2);
the edge pairs apart; per stratum (a pair counts in every stratum it belongs to); every disagreement
listed. A disagreement is a bug; fixing it means a new measurement.

---

## Q2. Agreement with Grype

**Images** (tags resolved to digests at freeze): `nginx:bookworm`, `postgres:16-bookworm`,
`node:20-bookworm-slim`, `ruby:3.3-slim-bookworm`, `php:8.3-cli-bookworm`.

**Per image**: `docker save` by digest → Syft (`docker-archive`, CycloneDX JSON) once → the same SBOM to
(a) Grype with the frozen DB and `GRYPE_INCLUDE_MATCHER_SUPPRESSIONS=true` (matches hidden inside the
matcher, e.g. distro NAK records, come back as `ignoredMatches`), and (b) `vulnmatch.match` with a DB
built by `build_db` from the frozen tracker snapshot (bookworm). Grype's Debian 12 rows are read once
per attempt from the frozen DB file in place (volume mounted read-only) with the frozen
`vulnmatch.grype_records`; the DB file's sha256 and row count are recorded.

**Unit**: (image, binary package name, version, vulnerability id), artifact type `deb`, namespace exactly
`debian:distro:debian:12`, on both sides. The agreement columns (ours, Grype, both, ours only, Grype
only, suppressed) count unique keys; "duplicate rows" is the number of active ours/Grype match rows beyond
their unique keys. TEMP, undetermined and not assessed are raw row counts of our output, kernel headers
the raw count of skipped (component, entry) pairs; linux (ours/Grype) counts unique keys. The scorer asserts ours = both + ours only + suppressed and
Grype = both + Grype only; a broken identity stops scoring.

**Set apart, never in the agreement counts**: matches whose searched source is `linux` (each side's
count shown); our `TEMP-` ids, `undetermined` entries, `not assessed` components and kernel-header
skips (counts shown). An ours-only key that is in Grype's `ignoredMatches` is counted as "suppressed by
Grype", not as ours-only.

**Causes** of each remaining disagreement, first rule that applies (`vulnmatch._cause`). A cause is given
only on evidence; when both data sets hold the same record and the tools still disagree, the row stays
`unexplained`, because that is where an ordering or rule bug would show.
- ours-only: `source-mapping` (Grype DB has the id under the binary name, not under our source name) →
  `data-coverage` (no Grype DB row for (our source, id)) → `data-value` (the Grype row is unaffected or
  its fixed version differs from ours) → `unexplained`.
- grype-only: `source-mapping` (Grype's searched name ≠ our source name) → `interpretation`, kernel
  header → `data-coverage` (no entry in our tracker snapshot for (source, id)) → `interpretation`,
  tracker `undetermined` → `data-value` (tracker `fixed_version` is `0` or differs from
  Grype's) → `unexplained`.
- Expected and listed now: open + `end-of-life` entries are reported by both (wont-fix ours, not-fixed
  Grype; 569 such records in the DB) and appear in the fix-state table, not as disagreements.

**Kernel headers** follow Grype 0.122.1's own ignore rules for its default
`match-upstream-kernel-headers: false` (`cmd/grype/cli/commands/root.go`, `ignoreLinuxKernelHeaders`):
binary name `linux(-.*)?-headers-.*` or `linux-kbuild-.*` with upstream `linux.*`, or `linux-libc-dev`
with upstream `linux`, full matches, indirect (upstream) matches only (`vulnmatch.kernel_header`).

**Report**: per image and total: ours, Grype, both, ours only, Grype only, suppressed by Grype,
duplicate rows, linux (ours/Grype), TEMP, undetermined, not assessed, kernel headers; causes by side; fix-state
pairs on agreed matches; the list of `unexplained` rows. A written judgement per unexplained row (from
the tracker entry and the Grype record) goes in a separate dated section below that list, never edited
into it. **Sensitivity table** (registered): the same with our TEMP rows and the `linux` source included
on both sides (ours, Grype, both, ours only, Grype only, suppressed; causes).

**Wording in RESULTS**: the first lines repeat all six disclosures, including "Grype is not ground truth; this is an
agreement analysis, not an accuracy figure." No claim beyond Debian 12, these five images and this
tracker / DB snapshot pair.
