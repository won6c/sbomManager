# Plan: "built from" and "contains" as two claims (engine 6, presence8, rev3; rev2 approved 2026-12-23)

**Problem.** Engine 5 has one kind of answer, "this file is X". When a program has a library linked in, it can say the library's name
as if it were the program (presence7: koka / mimalloc, lighthouse / jemalloc, inputplumber / libyaml, nickel / tree-sitter).

**What spent data say** (presence7 test, presence6 test5; no fresh file read). share = part of the file's telling strings that the
named source holds.
- These cases have a low share (0.06-0.13). But right names can be low too: with a cut at 0.2, 15 of 259 right names on Debian and 14
  of 172 on Alpine fall below it, and 12 of the 52 false ones (Go apart). So a low share must not drop the name.
- It must weaken the claim. "The file contains code of X" is true for a linked library and also for a file built from X.
- Only 40 of 300 presence7 files would then get a false "built from" (13.3%; it was 53), Go apart. Seen on spent data, not a result.
- Engine 5 almost never lists a second source (3 of 52 false cases), so other linked libraries go unseen.

**Others.** BinCoFer and LibAM detect contained libraries by comparing functions; Syft and Trivy read embedded package lists
(Go, Rust with cargo-auditable). We stay with strings: explainable, architecture-independent, no disassembly.

## Design

1. **Role of the name.** Engine 5's name with share >= c is `built-from`; below c it is `contains`. The name does not change.
2. **Contained list.** Take the strings the named source does not hold, rank sources on what is left, corroborate the best one on those
   strings only (k = 5, weight >= 8, as now), and require m times the weight of any rival on the same strings. If it passes, record
   `contains`, remove its strings, repeat (at most 10). When a rival is too close, record "one of X, Y" as ambiguous, not a name.
   Works from the pack alone; Go files excluded.
3. **Output.** `built-from` as today's component. `contains` as a component with that relation in a property and no version.
   Outside Debian each kind is a component only if its own test below passes; else a hint.

c = 0.2 is fixed here (rev2). m in {1.5, 2, 3} is the only choice left.

## Truth for "contains"

Distribution packages do not record linked C libraries, so files are built with known content. Alpine v3.25 has 342 origins with a
`-static` package (296 with a Debian counterpart, 278 of them in the pack, 45 without). These packages were left out of presence7.
Each file: 1-4 archives drawn by hash, a random 30-100% of the members of each, joined by `ld` into one ELF that is never run.
A `-static` origin without a Debian counterpart is added to half of the files as "own code nobody knows". Truth = the archives whose
strings are really in the file, mapped by Repology as in presence7. Origins split by hash: 1/3 dev, 2/3 test, never mixed.
An archive may itself hold a copied library (zlib inside another). Naming it counts as false; all such names are listed.

## Steps

1. Implement; choose m on 100 dev files (most libraries found with precision >= 90%). If no m fits: the contained list is
   dropped and only the role goes on.
2. Critic review of the code; freeze; tag.
3. **Fresh test 1, role:** Alpine v3.25 origins after the ones used, 300 A + 300 B, as in presence7.
   Pass: `built-from` precision in A >= 90% and at most 15% of B with a `built-from` name. Reported: how many right names became
   `contains`.
4. **Fresh test 2, contained list:** 200 built files. Pass: precision >= 90%. Recall reported beside engine 5, Syft and cve-bin-tool.
   CIs resample libraries, not files, since a library appears in several files.

Each runs once. Pass or fail, both are published. The two passes are separate: one can ship without the other.

**Limits.** Built files are simpler than real ones: no compiler dropping unused code, no program strings beyond the added
archive. Test 2 shows what the method can do, not a rate on real products. x86-64 only.

**Time box.** If step 1 is not done by 2026-12-27 or tests by 2026-12-30, stop and keep engine 5.

## rev2 (critic: Go-with-fixes)

- **c is fixed at 0.2, not selected.** rev1's rule (false `built-from` <= 12%) could only pick 0.3, which would weaken 28 of 172 right
  Alpine names. The cost at 0.2 on spent data: 14 of 172 (8%) on Alpine and 15 of 259 (6%) on Debian become `contains`. That is
  a weaker statement but still a true one, and the name stays visible.
- **The role test may well fail.** With Go files, 0.2 leaves 41 of 300 (13.7%) on the data it was looked up on. If that is the true
  rate, chance alone breaks the 15% limit about one time in four. Many of the 41 are the same software under another Repology name,
  which no threshold can fix. The limit stays.
- **Relabelling must not hide anything.** The role test also reports B files given a name of any kind, next to presence7's 17.7%,
  and lists every `contains` name. Test 1 cannot say whether a `contains` name is right in B; only test 2 checks that kind.
- **Algorithm, exactly.** Residual = the file's strings minus those held by the sources already recorded. Ranking, matching, weights
  and rivals all use the residual; background counts stay as they are. The rival's weight is taken over the whole residual. 10 is
  a limit against runaway loops; reaching it is recorded in the output.
- **Applies on Debian too**, where both kinds stay components.
- **What a versionless `contains` is for:** licence review and "which products hold this library". It never reaches CVE matching.
- The dev/test split of the archives uses its own seed. Wrong names caused by a copy inside an archive are found by reading the wrong
  names after scoring; they are described, not moved.

## rev3 (during implementation, before any dev file was scored)

A synthetic test showed that rev2's "the rival's weight is taken over the whole residual" is wrong: two different libraries in one
file would be each other's rival, and both would be ambiguous. The rival's weight is taken over the strings the best source
matched, which is what "on the same strings" in the design meant. After an ambiguous group only the best source's strings
are removed. Also fixed here: `-static` packages over 20 MB (LLVM, clang and a few more) are left out; an origin's
archives are pooled; the joined files are stripped. Limits and pass rules are unchanged.
