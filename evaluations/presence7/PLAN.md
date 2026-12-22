# Plan: does engine 5 hold outside Debian? Alpine test (presence7, rev2, approved 2026-12-23)

**Question.** Index from Debian 12, files built by Alpine: other compiler flags, other libc (musl), other versions.
(1) How often is the project named when Debian has it? (2) How often is a false name given when Debian does not have it?
(2) is a real closed-world test: nothing has to be hidden.

**Why Alpine.** A common container base outside the Debian family, with musl instead of glibc; `origin` in every package names its source package.

**Two arms, same source packages.** v3.25, the newest stable branch = primary. v3.18 (May 2023, about as old as
Debian 12, no longer updated) = secondary, for the origins it also has. Loss in v3.18 = other build; further loss in
the newest = version drift.

**Truth, not made by our tool.** Repology's project for the Alpine origin; right = the named Debian source belongs to the same
project in `debian_12`. One dated Repology dump (2026-12-22, 2.7 GB) is streamed once, only the two repositories' (repo, srcname,
project) rows are kept, hashes recorded. The API is not used (it requires identifying ourselves).
Strata: **A** = the project has a Debian 12 source; **B** = it has none. No relabelling after the run; doubtful wrong names
are listed and discussed beside the numbers, never moved.

**Sample.** Origins of main + community, x86_64, ordered by hash with a new seed; one eligible ELF per origin by
the earlier pick rule; -dbg/-dev/-doc/-static packages out. First 20 of each stratum = harness check only, nothing tuned. Then
**300 of A and 300 of B**. Packages checked through the signed index down to the data hash.

**Systems.** v4 and v5, unchanged. Nothing is tuned; the engines are the ones at tag `presence6-frozen` (via the pack if
SHIP_PLAN's equivalence holds, else the literal path).

**Measures (primary arm).** A: accuracy, precision, coverage with 95% CIs; v5 − v4 paired. B: share of files given any
name. Second arm: the same, on shared origins, paired between arms.

**Decision, fixed now.** On files from a system that is not Debian, or unknown, engine 5's names are listed as components
only if A precision >= 90% **and** B named <= 15% (point estimates). Otherwise they are listed as "similar to" hints, not
components, unless the image says it is Debian. Accuracy has no threshold: it is reported as the honest number.

**Failures.** As in presence6: a timeout or failed download without a name is not right in A and named in B.

**Limits.** Distribution builds, not vendor firmware; x86-64; Repology's grouping can be wrong; B contains forks
and bundled copies whose Debian name is partly informative but counts as false.

## rev2 (critic: Go-with-fixes)

- **Repology checked** (names only, no package opened): `repology.packages` has repo, srcname and effname; every Alpine and
  Debian 12 row has a srcname; no origin belongs to two projects. v3.25: 9,565 origins, 5,467 in A, 4,094 in B, 4 unknown
  (without origins that only have -dbg/-doc/-dev/-static packages: 9,562, 5,466, 4,092).
  v3.18: 6,852 origins, 4,482 / 2,366 / 4; 6,387 origins are in both. 34,278 of our 34,289 Debian sources are in it.
  The dump was read as a stream and only 275,394 name rows were kept; their hash goes into the freeze.
- Origins unknown to Repology are left out and counted. If a stratum runs out of eligible files, its real n is used.
- A includes projects that Debian has but our index lacks (no program or library, or left out). They stay in A, and
  their number is reported: missing them is a real limit of the tool.
- **New code:** APKINDEX reader and signature check, `.apk` reader (control hash from the index, data hash from the control
  segment), origin -> eligible ELF -> pick, a scorer for project-level truth and two strata. The code and the
  pre-registration are frozen and tagged before the 600 files are drawn, and get their own critic review.
