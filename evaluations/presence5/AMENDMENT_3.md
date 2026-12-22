# presence5 amendment 3 (2026-12-22)

Made after dev4 was seen, before the freeze and before any test4 decision. round.json says the run stops
when less than 15 GiB is free; the operator chose to go on with less, and the guard is now 3 GiB
(`H.MIN_FREE` in `evaluations/openworld_round.py`). The guard only stops a run between files; `run`
resumes in manifest order, so no decision depends on it. STAGE1_FREEZE_amended.json is regenerated
(the amendment-2 version is in git at 1330c55).
