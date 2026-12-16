Expected orderings produced by the real tools, not by this code:

- `dpkg_*.txt`: `dpkg --compare-versions` (lt/eq/gt) in `python:3.12-slim-bookworm` (Debian 12, dpkg 1.21).
- `apk_*.txt`: `apk version -t` in `alpine:3.20` (apk-tools 2.14.4).

`*_edge.txt` are hand-written boundary cases (epochs, `~`, `+dfsg`, binNMU `+bN`, `+debNuM`, leading
zeros; apk `_alpha/_beta/_pre/_rc/_p/_git`, letters, `-rN`). The apk zero handling was corrected three
times against these. `*_random.txt` are 3000 pairs each from a seeded generator (seed 20261216),
produced after those corrections and never used to change the code: they are the held-out check.
Line format: `<a> <b> <relation>`.
