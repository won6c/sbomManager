# Plan: fresh-file round for engine 5 (presence6) — DRAFT, needs approval

**Engine 5** = engine 4 + string index (top 5, θ 8, margin 3, share 0.3) + share 0.05 for string-proposed candidates.
Every number is fixed from spent data (PROBE.md), so there is no dev set and nothing is selected in this round.

**Data.** The frozen population and order continued: items 2001–2400 as test5 (n = 400). Items 1–2000 must equal the
earlier manifests. Sampling, truth (Source field) and download code as in presence5. Items after 2400 stay unopened.
The index was built before any of these files is chosen or read, from all sources, theirs included.

**Before the sample is drawn.** Engine 5 is added to `core.ENGINES`; the runner gets the absent-truth condition; a dry
run on spent test4 must reproduce 278 right and 43 names with truth absent; code, index hash, this plan and the
pre-registration are frozen and tagged.

**Measures.**
- Primary: accuracy(engine 5) − accuracy(engine 4), paired bootstrap 95% CI, as in presence5.
- Co-primary, safety: share of test5 files given any name when the true source, and every source with the same name
  once a trailing version is cut, is hidden from package map and index. Engine 4 is reported beside it.
- Secondary: accuracy, precision, coverage with CIs; gained and lost files; every wrong name and every absent-truth name
  listed; right answers by proposer; index without the 0.05 rule, and the 0.05 rule's losses.

**Decision, fixed now.** Engine 5 becomes the default only if the primary CI is above 0 **and** the absent-truth point
estimate is ≤ 15% (60 of 400). Otherwise engine 4 stays and the index is a "similar source" hint only. One run; no
retune and rerun on these files. A crash is resumed, not restarted with changes; changes go to an amendment.

**What it will not show.** Index and files come from one Debian snapshot: versions match exactly. Files from other
distributions or vendors should score lower. A separate test on another distribution (label = that
distribution's source package) is the next plan, after this one.

**Cost.** Mostly package downloads, as in presence5; candidate literals are already on disk. Stops below 3 GiB free on C:.

## rev2 (critic: Go-with-fixes)

- **Seed:** `presence2-2026-12-21|presence6`, 2,000 replicates.
- **Systems:** `v4` (engine 4), `v5` (engine 5), `v5_noname` (index without the 0.05 rule), each with truth present and absent.
- **Runner:** `openworld_round.py` has no absent-truth condition yet. It gets the probes' wrappers (truth hidden in package
  map and ranking; `share` not told what is hidden, so hidden-only strings count as unexplained) and a score that counts
  any name as wrong. Gate for the freeze: 278 and 43 on spent test4, file by file equal to the probe.
- **Failures must not flatter the safety number** (added by us, not raised in review). Timeout 1,800 s as in presence5. A
  transient download failure is retried after the run. If a file still ends in a timeout or transient failure and has
  no name, it counts as not right in the primary and as **named** in the absent-truth measure. Sources over the size cap
  or without an upstream archive are not failures: that is how the tool behaves.
- **Sampling failures** follow presence5: the order continues until 400 eligible files are found.
