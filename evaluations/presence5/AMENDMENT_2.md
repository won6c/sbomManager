# presence5 amendment 2 (2026-12-22)

Made **after dev4 was seen, before the freeze and before any test4 decision**. PLAN rev2 set a 120 s
per-file timeout; it is now 1,800 s. Nothing else changes: no engine code, parameter, grid or rule.

- What happened on dev4: `off` and `v4_noratio` are the same configuration but gave 48 and 49 right.
  One file (hugo, 14 MB of string data) took 175 s when its strings' Go background counts were
  computed for the first time (timeout in `off`) and 11 s once they were memoised (right in
  `v4_noratio`). The answer depended on run order and machine speed.
- Direction, stated: on test4, v4 is the first Go system to run on each file, so the old limit could
  only cost v4 right answers. The change can therefore favour v4 over v3.
- dev4 is re-run with the new limit; the first run's files are kept (`dev_*_before_amendment2.json`
  in the work directory). It had selected m = 2, r = 3/10 (54 right; `off` 48, or 49 without the timeout).
- STAGE1_FREEZE_amended.json is regenerated (the amendment-1 version is in git at f3346f7).
