# Pre-registration: the role of engine 5's name on fresh Alpine files (presence8)

Frozen with code, pack, Repology rows and Alpine indexes before any test package is opened (`STAGE1_FREEZE.json`, tag
`presence8-stage1`); sample hashes follow in `FREEZE_presence8.json` (tag `presence8-frozen`) before the one run. Not edited
afterwards. Plan: `PLAN.md` rev3. Its other half, the contained list, failed on dev files and is dropped (`DEV8.md`).

**Question.** presence7: engine 5 gave a name to 17.7% of Alpine files whose project Debian lacks (limit 15%). If names that explain
less than a fifth of the file's telling strings are only called `contains`, do the remaining `built-from` names stay within the limit?

**Data.** As in presence7: Alpine v3.25 origins with a Repology project, in presence7's hash order, one ELF file each by its rule.
Stratum A: Debian 12 has the project; B: it has not. Test: the 300 eligible origins of each stratum after the 320 presence7 used. No
v3.18 arm. Truth: any Debian 12 source of the same project; it reaches only the scorer.

**System.** Engine 5 as measured in presence7 (`v5`: pack, Debian downloads for the rest), then `role.py`: share >= 1/5 is
`built-from`, below is `contains`; a Go file's name is `built-from`. The names themselves are engine 5's.

**Measures**, 95% bootstrap CIs over files. For `built-from`, `contains` and any name: in A right, named, accuracy, precision; in B the
share of files given one, all listed. Right names weakened to `contains` in A are listed.

**Decision** (point estimates): `built-from` precision in A >= 90% and at most 15% of B with a `built-from` name: outside Debian,
`built-from` names are components, `contains` names stay hints. Otherwise all names stay hints there, as now.

A file whose source could not be fetched is tried 3 times; if it still has no name, it is not right in A and a false `built-from`
name in B. No time limit per file. One run; no retuning and rerun; no relabelling.

**Disclosures.**
1. 1/5 was looked up on presence7's files, where it leaves 41 of 300 (13.7%) false `built-from` names. If that is the true rate, chance
   alone fails this test about one time in four.
2. Calling a name `contains` lowers the measured rate without removing the name. So the rate of any name is reported beside it.
   Whether a `contains` name in B is right is not measured.
3. B holds the same software under other Repology names, and forks. They count as false.
4. Plan and code were reviewed by sub-agents of the same model family, not by outside people.
