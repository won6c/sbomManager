# Pre-registration: engine 5 on Alpine files (presence7)

Frozen with the code, the pack, Repology's name rows and the Alpine indexes before any test package is opened
(`STAGE1_FREEZE.json`, tag `presence7-stage1`); the sample's hashes follow in `FREEZE_presence7.json` (tag
`presence7-frozen`) before the one run. Not edited afterwards. Plan: `PLAN.md` rev2.

## Question

The pack is made from Debian 12 sources. On files built by Alpine: (A) how often does engine 5 name the project when Debian
has it, and (B) how often does it name something when Debian does not have it?

## Data

Origins of Alpine v3.25 main + community, x86_64, with a Repology project, ordered by hash (seed
`presence7-2026-12-23`). Stratum **A** (5,466 origins): the project has a Debian 12 source. **B** (4,092): it has none. One ELF
file per origin: the package with the least hash among those with an eligible ELF, then the path with the least
hash; `-dbg`, `-doc`, `-dev` and `-static` packages left out. The first 20 eligible origins of each stratum were a harness check
and are not in the test. **Test: the next 300 of A and 300 of B.** For origins v3.18 also has: the same package and path
there, else its own pick. Packages are checked from the signed index to the data hash. Packages that are gone from the mirror,
too large or unreadable are skipped and counted.

**Truth:** any Debian 12 source in the origin's Repology project (dump of 2026-12-22). It reaches only the scorer.

## Systems

`v4` and `v5` (engines 4 and 5): the pack, with Debian source downloads for Go files and sources outside it, as measured in
presence6. `v5_pack_alone`: the pack only, as shipped offline. No parameter is changed or chosen here.

## Measures (v3.25)

- A: accuracy, precision, coverage of each system with 95% bootstrap CIs (2,000 replicates); v5 − v4 paired.
- B: share of files given any name, with CI; every such name listed.
- v3.18: the same; v5's accuracy in v3.25 minus v3.18 on the A origins both have, paired. The difference between Debian's 66.5%
  and v3.18 is not a measured effect: the populations differ.
- Also: how many A origins have a right source in the pack; Go files; wrong names; abstain reasons; right by proposer.

A file without a name because of a timeout (1,800 s) or a failed download is not right in A and **named** in B. Failed
downloads are retried once after the run.

## Decision (v3.25, `v5`, point estimates)

Precision in A >= 90% **and** at most 15% of B named: on files from a system that is not Debian, or unknown, engine 5's names
stay components. Otherwise they are listed there as "similar to" hints, not components. No threshold on accuracy. One run;
no retuning and rerun on these files; no name is relabelled afterwards.

## Disclosures

1. The harness check was seen before this freeze: v3.25, 20 files each: v5 13 right of 13 named in A, and 5 of 20 named in
   B (i3lock for i3lock-color, apache2 for apache-mod-md, libxlsxwriter for a PHP extension that wraps it, renderdoc for cosmic-osk,
   xterm for mrxvt). Several are forks or wrappers. The limit and the engine were not changed because of it; it may well be exceeded.
2. Repology's grouping is not ours but can be wrong. Its data carries no stated licence: only the hash of the rows used is
   published, not the rows.
3. B is not "the tool should be silent" in every reader's eyes: a fork's parent can help an analyst. It counts as false here.
4. A includes projects Debian has but the pack lacks. They count against the tool.
5. Plan and code were reviewed by sub-agents of the same model family, not by outside people.
