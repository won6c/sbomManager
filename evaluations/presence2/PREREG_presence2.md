# Pre-registration: open-world producer-source attribution (presence2)

Status: **frozen (FREEZE_presence2.json); run once on 2026-12-21 after the learner approved; results in [RESULTS_presence2.md](RESULTS_presence2.md).**
Plan: `plan_presence_v2.md` rev3 (outside the repository; three review rounds, last Go-with-fixes, all applied).
Stage 1 (every rule, constant and code file decided before any sample was drawn) is frozen in
`STAGE1_FREEZE.json` (commit 4fbe581), reviewed by an independent auditor (Go-with-fixes; the one
Medium, a cache-marker bug, was fixed in 3780fb2 before the freeze).

## Question

**Producer-source attribution of ELF files with upstream originals from the same Debian snapshot
(same-snapshot condition).** Given only the bytes of one ELF file from Debian 12 (bookworm, main, amd64),
does the tool name the Debian source package that built it?

The condition is favourable on purpose and is stated in every result: the upstream originals come from
the same snapshot that built the file, so a match between the file's strings and the original is easier
than for a vendor binary of unknown version. Not claimed: accuracy for embedded (static) copies, versions,
CVEs, vendor firmware, anything outside Debian, superiority over RelicBOM (arXiv 2611.41599) or any tool.

## Method under test (frozen in stage 1)

`src/binsbom/openworld/`: strings of the file (`.rodata*`, `.data.rel.ro*`) -> five proposal rules
(source path, banner, copyright line, error prefix, user agent) -> rule-only map to Debian source packages
-> top 5 candidates. **(a) proposal only** = the first candidate. **(b) proposal + non-overlapping
corroboration** = among candidates whose upstream `.orig` literals (minus strings with background df > D,
minus every string a proposal rule matched, minus every string containing the candidate's token or name)
fully match >= k distinct strings of the file with weight sum (1/max(df,1), exact Fraction) >= theta, the
one with the largest sum. Only (b)'s top-1 is a component.

## Measures

Per test item: `correct_a`, `correct_b` in {0,1}; abstain or failure = 0.
- **Primary:** accuracy_b = sum(correct_b)/n, accuracy_a likewise, and **accuracy_b - accuracy_a**, each
  with a paired row bootstrap 95% percentile CI (2,000 replicates, seed and indices in `stage1.json`).
- **Co-secondary, always reported with the primary:** precision (correct / items with a top-1) and
  coverage (items with a top-1 / n), for (a) and (b). Corroboration can raise precision only by
  abstaining more; coverage makes that visible.
- Abstain reasons per class (`spec.FAILURES`), residue quartiles (reported, no claim).
- No success or failure wording is fixed in advance: the values and intervals are reported as they are.

## Data (built after the stage-1 freeze, in the frozen order)

| step | result | record |
|---|---|---|
| fold split | sha256('presence2-fold\|'+source)[0] < 0xC0 -> background | `stage1.json` |
| background df | popcon top 2,000 binary packages of the background fold: 1,644 read, 355 with no eligible path, 1 cap-exceeded (chromium); 1,244 sources; 254,320 strings with df >= 2 | `background/summary.json`: packages.tsv `1c368643…`, df.bin `35e685f2…` |
| sample | first 500 eligible q3-fold sources in sha256(seed\|source) order (1,227 examined, 727 with no eligible ELF): 100 dev, 400 test | `sample/summary.json`: manifest `c7ce27f9…`, truth_dev `84783978…`, truth_test `30f1a60d…` |
| dev selection | every one of the 45 grid points gives 10/100 correct for (b); tie rule (larger theta, larger k, smaller D) -> **D = 5, k = 5, theta = 8** | `dev_selected.json`, `dev_grid.json` |

### Dev split, selected setting (development data, not a result)

(b) 10 correct, 2 wrong, 88 abstain (no-proposal 32, unmapped 41, no-strings 3, not-corroborated 10,
no-orig 2). (a) 9 correct, 15 wrong. The true source was among the candidates for 11 of 100. Both (b)
"wrong" answers named a library the package embeds (`python-confluent-kafka` -> `librdkafka`,
`ceph` -> `gf-complete`): wrong as a producer, which is what this question scores. The dev split shows the
proposal step, not corroboration, limits coverage; the rules were **not** changed after seeing it.

## Context baselines (no superiority claim)

`baselines.py`, each on the 400 test files only, names hashed:
- **cve-bin-tool 3.4** (product checkers), image built from the external pilot's frozen requirements with
  its frozen sqlite version map, `--network none`, image id recorded;
- **Syft 1.57.2** (digest from `ci/tools.lock.json`), one ELF per directory, `--network none`;
- **current presence** (fingerprint DB `presence-db.json.gz`, sha256 = `ci/presence-db.sha256`).

They answer a different question (known products / known libraries), so they are scored **leniently**:
correct when *any* reported name maps, by the same rule-only map, to the truth source. Coverage = any name
reported. Bootstrap CI with seed sha256(seed|'bootstrap-baseline|'+tool).

## Run rules

- One work root: `~/work/presence2_work/` (outside the repository). `run_frozen.py run` refuses to start,
  and `run_frozen.py score` to score, unless every hash in `FREEZE_presence2.json` matches: stage-1 record,
  this package's files, background and sample files, selected setting, test sample bytes, InRelease,
  keyring, Python environment, baseline image ids, presence DB.
- The test run reads only `samples/<id>.elf` and `manifest.json`; `truth_test.json` is read only by the
  scorer. The run is resumable item by item; an item is never re-run once written.
- Network during the run: only the open-world fetch policy (HTTPS, deb.debian.org / snapshot.debian.org,
  signed indexes, sha256-checked files). Baselines run with no network.
- n = 400 (the reduction rule — n = 200 and one baseline if the package was not ready by 2026-12-27 — is
  not triggered: this package was written on 2026-12-21).
- Every command is appended to `commands.jsonl`. One run; any failure is reported, not retried with
  changed settings.

## Disclosures

1. **Redirect amendment to the plan.** The plan said "no redirects". snapshot.debian.org answers every
   archive path with a 302 to its own content-addressed store (`/file/<sha1>/<name>`, same host); only that
   exact shape is followed, sha256 still gates parsing (decided during implementation, before any sample).
2. **Reviewer.** Codex could not be used on 2026-12-21 (the configured model was refused for the account);
   an independent auditor sub-agent reviewed stage 1 and this package instead (package: Go-with-fixes; the two Medium findings — an unguarded parse of cve-bin-tool output and a freeze check that passed without `--db` — and two Low ones were fixed before the freeze).
3. **Pre-freeze smoke checks** used background-fold packages only (libexpat1, curl, libcurl4, zlib1g),
   without a df table; no rule was changed after them.
4. **Operator exposure.** The sampling log printed each examined source name, so the operator saw which
   q3 sources were sampled (not which item is which id). Nothing frozen was changed afterwards; the only
   choice after sampling, (D, k, theta), was made by the frozen objective on the dev split.
5. The dev breakdown above was inspected (dev data). The test split has not been opened.
6. Baseline mechanics were dry-run on one synthetic compiled file only.
7. Implementation decisions not spelled out in the plan (all reviewed in stage 1): banner '/' given to the
   user-agent rule; frozen stop list; Contents/size eligibility shortcut; df stored only for df >= 2;
   no -dbg/-doc exclusion in the background; item id = sha256 of the bytes; literal sets cached on disk;
   residue = longest explaining suffix; lexer rules; percentile indices.
