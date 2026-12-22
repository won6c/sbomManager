# Pre-registration: engine 5 (string index) vs engine 4 (presence6)

Frozen with the code, the index hash and `ROUND_PLAN.md` before any fresh file is chosen or read
(`STAGE1_FREEZE.json`, tag `presence6-stage1`), and not edited after that. The sample's hashes are then recorded in
`FREEZE_presence6.json` (tag `presence6-frozen`) before the one run.

## Question

On Debian 12 (bookworm, main, amd64) ELF files, with an index built from the same snapshot's upstream sources, does
engine 5 name the producing source package more often than engine 4, without giving more than 15% of the files a
false name when the true source is unknown to it?

## Systems (round.json)

| | string index (top 5, θ 8, margin 3, share 0.3) | share 0.05 for names found in strings |
|---|---|---|
| `v4` = engine 4, the default | – | – |
| **`v5` = engine 5** | yes | yes |
| `v5_noname` | yes | – |

Each decides every file twice: with all sources known, and with the true source and every source of the same name once
a trailing version is cut hidden from the package map and the index ranking. `share` is not told what is hidden, so
strings only the hidden sources hold count as unexplained. Truth reaches the program only for this hiding.

## Data

Items 2001–2400 of the frozen order = **test5, n = 400**, no dev set. Items 1–2000 must equal the earlier manifests.
Sampling continues until 400 files are eligible. Truth = Source field of the chosen binary package. Items after 2400
stay unopened. The index holds 21,079 of the 21,143 sources that ship a program or library (56 over a size cap, 8 in
an odd format are missing), those of the test files included; it was built before the sample.

## Measures

- **Primary:** accuracy(v5) − accuracy(v4), paired row bootstrap 95% CI, 2,000 replicates, seed
  `presence2-2026-12-21|presence6`.
- **Co-primary, safety:** share of test5 given any name by v5 with the truth hidden, point estimate. v4 beside it.
- Secondary: accuracy, precision, coverage with CIs; gained and lost files; wrong names and truth-hidden names, all
  listed; right answers by proposer and by ecosystem; Go files; v5 − v5_noname, paired.

## Failures

Timeout 1,800 s per decision. Files that met a failed download are run once more after the run; the later row counts
and both are kept. A file that ends without a name and with a timeout, a failed download or a failed verification counts
as not right with the truth present and **as named** with it hidden. A source over the size cap or without an upstream
archive is not a failure: that is how the tool behaves.

## Decision

Engine 5 becomes the default only if the primary CI is above 0 **and** at most 60 of 400 files are named with the truth
hidden. Otherwise engine 4 stays and the index is shown only as a "similar source" hint. One run. Nothing is retuned and
rerun on these files. A crash is resumed; any change goes to an amendment file and is reported.

## Disclosures

1. Every number of engine 5 was chosen or checked on spent files (`PROBE.md`: three probes on presence4 test3 and
   presence5 test4). On test4 it had 278 right against 230, and named 43 with the truth hidden.
2. A dry run of this runner on spent test4 repeated the last probe file by file before the freeze.
3. Index and files come from one snapshot, so versions match exactly. That is favourable; other distributions,
   vendors and versions should score lower and are not measured here.
4. "Truth hidden" hides packages by name. A fork or an embedded copy under another name stays visible: naming it counts
   as false, although it may be informative.
5. The plan was reviewed by a sub-agent of the same model family, not by outside people.
