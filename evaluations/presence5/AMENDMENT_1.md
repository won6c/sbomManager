# presence5 amendment 1 (2026-12-22)

Made after the stage-1 freeze (866c2ad) and after the sample was drawn, **before any decision on dev4
or test4 was computed**. PLAN.md, round.json and STAGE1_FREEZE.json are unchanged; the hashes that hold
from here are in STAGE1_FREEZE_amended.json. Only `evaluations/openworld_round.py` differs.

1. **Downloads are outside the 120 s timeout.** The timeout covered fetching upstream sources, and v3
   ran first for each file: v3 could time out on a download that v4 then found in the cache, which would
   favour v4. An interrupted cache write could also leave a damaged literal set. Each file's candidate
   literals are now fetched first and shared by all systems; the timeout covers the decision only.
2. **The freeze check reads the amended stage-1 hashes** and records this file's hash.

Found by a code review of 3ab85b4 (cache write) and while following it up (the v3/v4 asymmetry).
Check on spent presence4 test3: 6 systems x 400 files, 2,400 rows, 0 differences, 0 timeouts.
