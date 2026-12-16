# DevSecOps measurements

Pre-registered in PREREG.md; inputs frozen in manifest_a.json, name_map.json, pairs/. One post-run
scorer fix (Amendment 1 in PREREG.md: a crash on rows without a truth version; no metric changes).
Raw outputs (not in git): `~/work/devsecops_measure/a` (per binary: Syft, Trivy, presence, pipeline
SBOMs, Grype JSON, run.log, grype-db-status.json) and `~/work/devsecops_measure/b` (per pair: build
log, source/artifact SBOMs, presence, drift, cyclonedx-cli diffs).

## A. Hidden components (post-hoc benchmark on the pilot corpus, stripped binaries)

Units: 116 binaries, 108 target rows, 109 positive and 1283 negative library decisions.

| tool | target library recall | precision | false reports | binaries with a false report | failed runs |
|---|---|---|---|---|---|
| Syft | 0/108 = 0.00 | 0/0 | 0/1283 = 0.00 | 0/116 = 0.00 | 0 |
| Trivy | 0/108 = 0.00 | 0/0 | 0/1283 = 0.00 | 0/116 = 0.00 | 0 |
| pipeline (Syft + presence) | 88/108 = 0.81 | 89/89 = 1.00 | 0/1283 = 0.00 | 0/116 = 0.00 | 0 |
| cve-bin-tool 3.4 (pilot, reused) | 52/108 = 0.48 | 53/53 = 1.00 | 0/1283 = 0.00 | 0/116 = 0.00 | 0 |

Version of the target library: Syft: {'not detected': 108}; Trivy: {'not detected': 108}; pipeline (Syft + presence): {'no version': 88, 'not detected': 20}; cve-bin-tool 3.4 (pilot, reused): {'not detected': 56, 'exact': 50, 'wrong': 2}

### CVE output (Grype on each SBOM, one recorded DB; target library only; (binary, CVE) pairs)

| tool | Affected | Fixed (backport) | Not Present | Not Affected | Unknown truth (excluded) | IDs with no pilot label | failed scans |
|---|---|---|---|---|---|---|---|
| Syft | 0/38 | 0/46 | 0/183 | 0/196 | 0/56 | 0 | 0 |
| Trivy | 0/38 | 0/46 | 0/183 | 0/196 | 0/56 | 0 | 0 |
| pipeline (Syft + presence) | 0/38 | 0/46 | 0/183 | 0/196 | 0/56 | 0 | 0 |
| truth-version counterfactual (not scanner output) | 35/38 | 43/46 | 64/183 | 0/196 | 46/56 | 873 | 0 |

## B. Drift classifier on constructed pairs (conformance, not accuracy)

| pair | labelled item | label | drift.py | cyclonedx diff, augmented SBOM | cyclonedx diff, Syft only |
|---|---|---|---|---|---|
| 1-python-control | pkg:generic/expat | static-linked | static-linked | True | False |
| 1-python-control | Simple Launcher | unresolved | unresolved | True | True |
| 2-dev-only | pkg:generic/expat | static-linked | static-linked | True | False |
| 2-dev-only | pkg:pypi/pytest | dev-or-build | dev-or-build | True | True |
| 2-dev-only | pkg:pypi/iniconfig | dev-or-build | dev-or-build | True | True |
| 2-dev-only | pkg:pypi/pluggy | dev-or-build | dev-or-build | True | True |
| 2-dev-only | Simple Launcher | unresolved | unresolved | True | True |
| 3-version-mismatch | pkg:generic/expat | static-linked | static-linked | True | False |
| 3-version-mismatch | pkg:pypi/requests | version-mismatch | version-mismatch | True | True |
| 3-version-mismatch | Simple Launcher | unresolved | unresolved | True | True |
| 4-static-zlib | pkg:generic/zlib | static-linked | static-linked | None | None |
| 5-static-mbedtls | pkg:generic/mbedtls | static-linked | static-linked | None | None |
| 6-go | pkg:golang/stdlib | artifact-only | artifact-only | True | True |
| 6-go | pkg:golang/example.com/pair6 (uncertain before run) | artifact-only | artifact-only | False | False |

Labelled items classified as labelled: 14/14

Unlabelled review items (counted as false review items):

- 1-python-control: 0 
- 2-dev-only: 0 
- 3-version-mismatch: 0 
- 4-static-zlib: 0 
- 5-static-mbedtls: 0 
- 6-go: 0 
- 7-static-lzma-outside-db: 0 
- 8-dynamic-zlib: 0 

## Notes on reading these tables (written after scoring; no number above was changed)

- **Diff baseline `None` (pairs 4, 5):** cyclonedx-cli 0.33.1 exits with an exception when the source
  SBOM has no `components` key, which is what Syft produces for a source tree of only a C file and a
  Dockerfile. The baseline could not run on these pairs; `None` means "baseline failed", not "not surfaced".
- **Diff, Syft only = `False` for expat (pairs 1–3):** without the presence step the shipped image's SBOM
  has no component for the expat compiled into CPython's `pyexpat`, so a plain SBOM diff has nothing to
  show. With the augmented SBOM the diff lists it as added, but unclassified.
- **Controls:** pair 7 (static liblzma, outside the DB) produced no static-linked entry, as labelled:
  that library is invisible to this pipeline. Pair 8 (dynamic zlib owned by the runtime's package)
  produced no static-linked entry. No `must_not` violations in any pair.
- **A, operational CVE output is 0 for all three SBOM tools.** Syft and Trivy see none of these
  libraries; the pipeline sees 88 of them but, by design, gives them no version, so Grype has nothing
  to match. The counterfactual row (true upstream version plus the frozen CPE per library, one frozen
  Grype DB; not scanner output) illustrates the trade-off of version matching here: it raises 43 of 46 backport-fixed and 64 of 183 not-present (binary, CVE)
  pairs, next to 35 of 38 affected ones. 873 further IDs have no pilot label at all.
- **A, precision 89/89 for the pipeline:** 88 target libraries plus the zlib that `libxml2_app`
  links (a negative app whose linker map has zlib). cve-bin-tool's 53/53 is the same kind of count.
- This is a post-hoc benchmark on data binsbom was already measured on in the pilot (PREREG §A); B is a
  designed-case conformance test (PREREG §B). Neither is a population estimate.
