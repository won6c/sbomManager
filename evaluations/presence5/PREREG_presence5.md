# Pre-registration: open-world identification v4 vs v3 (presence5)

Status: **draft until FREEZE_presence5.json exists.** Frozen with the package before the test4 run and
not edited after it.

## Question

On Debian 12 (bookworm, main, amd64) ELF files, with upstream originals from the same snapshot
(same-snapshot condition, favourable by design): does v4 name the producing source package more often
than v3?

## Systems (round.json `systems`)

| | Go path + Go literals | kodi/ocaml/framework exclusion | small-V ratio |
|---|---|---|---|
| v3 (presence4 frozen: D=5, k=5, θ=8, G=10, N=10, tie=weight, veto off) | – | – | – |
| **v4** | yes | yes | selected on dev4 |
| v4_nogo | – | yes | as v4 |
| v4_noex | yes | – | as v4 |
| v4_noratio | yes | yes | – |

The ratio point is the one in `dev_selected.json` (hashed in the freeze; reported in DEV4.md).

## Data

The frozen population and order continued: items 1–1500 equal the presence2, presence3 and presence4
manifests (checked), dev4 = items 1501–1600, **test4 = items 1601–2000 (n = 400)**; no source package
overlaps an earlier sample. 5,144 sources examined in all. Truth = Source field of the chosen binary
package. The runner reads only `<id>.elf`. Go background: Go files of the spent samples, one per source.

## Measures (test4)

- **Primary:** accuracy(v4 b) − accuracy(v3 b), paired row bootstrap 95% CI, 2,000 replicates,
  presence3's `score_paired`, seed `presence2-2026-12-21|presence5`.
- Co-secondary: accuracy, precision, coverage with CIs for v3 and v4 (a, b).
- Ablations, paired: v4 minus v4_nogo, v4_noex, v4_noratio. Each says what that part adds given the
  others; none is a second primary, and no correction for several comparisons is applied.
- Secondary: Go files right and wrong per system (more wrong Go answers under v4 than v3 is reported as
  a regression of the Go part whatever the primary says); wrong answers naming an excluded host; right
  (b) per ecosystem; abstain reasons, timeouts included; every wrong answer listed.
- CIs are rounded outward to two decimals.
- Stop rule for the improvement loop: if the primary CI contains 0, no further round of this kind.

## Disclosures

1. v4 was designed on presence4's dev3 and test3 (spent), including a probe that changed the Go top-1
   rule and removed nginx, php and obs-studio from the exclusion table (PLAN rev3).
2. Amendment 1: after sampling, before any dev4 decision — downloads moved out of the per-file timeout.
3. Amendment 2: **after dev4 was seen**, before the freeze — timeout 120 s → 1,800 s. It can favour v4.
4. The dev4 re-run after amendment 2 was first stopped by the 15 GiB disk guard and then repeated;
   amendment 3 lowered that guard to 3 GiB. It decides only whether the run stops, not any answer.
5. The plan and the code were reviewed by sub-agents of the same model family, not by outside people.
6. The operator saw dev4 decisions. test4 truth and decisions are not opened before the run.
7. Baselines (cve-bin-tool, Syft, fingerprint presence) are not re-run.
