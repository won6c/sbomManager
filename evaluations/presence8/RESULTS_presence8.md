# Results: the role of the name on fresh Alpine files (presence8)

One run, 2026-12-23, at tag `presence8-frozen`; freeze checks passed before and after it and before scoring. No unfetched source, nothing
retried. Amendment 1: 5 of the 600 files had been downloaded, not scored, during presence7. `results/score_role.json`.

| | `built-from` | `contains` | any name (= engine 5) |
|---|---|---|---|
| A: Debian has the project (300): right | **177 (59.0% [53.7, 64.3])** | 17 | 194 (64.7% [59.3, 70.0]) |
| A: named, precision | **177, 100%** | 21, 81.0% [63.6, 96.0] | 198, 98.0% [95.9, 99.5] |
| B: Debian lacks it (300): given a name | **33 (11.0% [7.7, 14.7])** | 8 (2.7%) | 41 (13.7% [10.0, 17.7]) |

**Decision (fixed before the files were drawn):** `built-from` precision 100% >= 90%: met. False `built-from` names 11.0% <= 15%: met.
So outside Debian `built-from` names are components; `contains` names stay hints. Implemented as engine 6, the default with a pack.

## How to read it

- **The role is not the only reason it passed.** Names of any kind were given to 13.7% of B here and to 17.7% in presence7, by the same
  engine: this sample was easier. The role took 8 of 41 away. The two samples together, any name: 94 of 600 (15.7%).
- The price: 17 of 194 right names in A (8.8%) became `contains`.
- All 4 wrong names in A are on the `contains` side: supertuxkart / angelscript and hlint / ghc are parts of the program; dqlite / raft and
  tcl9 / tdbc are close relatives.
- `contains` in B: tic-80 / mruby, onnxruntime / onnx, libfossil / sqlite3, xplr / libyaml and rustnet / libbpf look like linked or
  copied-in code; kglobalacceld / kglobalaccel and libgedit-amtk / amtk are relatives; cosmic-monitor / renderdoc looks wrong. Our reading, not measured.
- Many of the 33 in B are the same software under another name in Repology (py3-pillow / pillow, py3-smbc / pysmbc, raft / raft,
  raptor2 / raptor2). They count as false; nothing was relabelled.
- Go files: 6 in A, 36 in B. Their role is always `built-from`.

The plan's other half, listing every linked library, failed on dev files and is not shipped (`DEV8.md`).

**Limits.** As presence7: distribution builds, x86-64, one file per source package; not vendor firmware. This run used Debian
downloads for Go files and sources outside the pack.

**The shipped command, offline** (run afterwards on the same 600 files, not part of the test): 595 files get the same name and role. 4 Go files
in A lose their right name. One file gains a right one, libretro-desmume: its close rival desmume is not in the pack, so nothing
blocks the name. Such a gain could also be a wrong name. In total 174 of 174 `built-from` names right in A, the same 33 in B.
