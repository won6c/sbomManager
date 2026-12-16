# Results v1.5: build records and version hints

M2 is post-hoc: the corpus, its truth and the cve-bin-tool baseline were known before the version patterns were written. Pre-registered in PREREG_v15.md; inputs frozen in FREEZE_v15.json.

Attempts: [{"event": "start", "attempt": 1, "time": 1797407546.3195498, "commit": "d6202904781d1293247d8fa70829d088f643c237", "freeze_sha256": "e18b94cf859779273efadf10b7a192665f190e82c007385e54a1fb7982e47115", "argv": ["evaluations/devsecops_v15/run_v15.py", "run"]}, {"event": "end", "attempt": 1, "time": 1797408619.9315674, "exit": 0, "raw_manifest_sha256": "8711fb8c79f2148265fc2d6b49032bf66a36f1271302c5ed0bd9c508a2698531"}]

## M1. Build-record conformance (expected vs. observed; not an accuracy figure)

| case | expected | observed | match | context: Syft lists zlib / presence zlib (hint) |
|---|---|---|---|---|
| normal | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "retained_in_map", "dpkg"]], "components": ["pkg:deb/debian/zlib@1:1.2.13.dfsg-1%2Bdeb12u1?arch=source&distro=debian-12"]}` | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "retained_in_map", "dpkg"]], "components": ["pkg:deb/debian/zlib@1:1.2.13.dfsg-1%2Bdeb12u1?arch=source&distro=debian-12"], "reason": null}` | yes | no / yes (hint 1.2.13) |
| unused-l | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [], "components": []}` | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [], "components": [], "reason": null}` | yes | no / no |
| gc | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "extracted-but-discarded", "dpkg"]], "components": []}` | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "extracted-but-discarded", "dpkg"]], "components": [], "reason": null}` | yes | no / no |
| lto | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "lto-unresolved", "dpkg"]], "components": []}` | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "lto-unresolved", "dpkg"]], "components": [], "reason": null}` | yes | no / yes (hint 1.2.13) |
| stripped | `{"attach_state": "unlinked_build_record", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "retained_in_map", "dpkg"]], "components": []}` | `{"attach_state": "unlinked_build_record", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "retained_in_map", "dpkg"]], "components": [], "reason": null}` | yes | no / yes (hint 1.2.13) |
| two-a | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "retained_in_map", "dpkg"]], "components": ["pkg:deb/debian/zlib@1:1.2.13.dfsg-1%2Bdeb12u1?arch=source&distro=debian-12"]}` | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "retained_in_map", "dpkg"]], "components": ["pkg:deb/debian/zlib@1:1.2.13.dfsg-1%2Bdeb12u1?arch=source&distro=debian-12"], "reason": null}` | yes | no / yes (hint 1.2.13) |
| two-b | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [], "components": []}` | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [], "components": [], "reason": null}` | yes | no / no |
| copied | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "retained_in_map", "unknown"]], "components": []}` | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libz.a", "retained_in_map", "unknown"]], "components": [], "reason": null}` | yes | no / yes (hint 1.2.13) |
| own-archive | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libfoo.a", "retained_in_map", "unknown"]], "components": []}` | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libfoo.a", "retained_in_map", "unknown"]], "components": [], "reason": null}` | yes | no / no |
| relative | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libfoorel.a", "retained_in_map", "unknown"]], "components": []}` | `{"attach_state": "attached", "status": "ok", "parse_status": "ok", "inputs": [["libfoorel.a", "retained_in_map", "unknown"]], "components": [], "reason": null}` | yes | no / no |
| thin | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [], "components": []}` | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [], "components": [], "reason": "archive member lines not parseable: ['/tmp/foo.o                    /tmp/ccvyRsF5.o (foo_add)']"}` | yes | no / no |
| dup-members | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [["libdup.a", "parse-ambiguous", "unknown"]], "components": []}` | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [["libdup.a", "parse-ambiguous", "unknown"]], "components": [], "reason": "ambiguous archive input(s): ['/tmp/libdup.a']"}` | yes | no / no |
| mixed | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [["libdup.a", "parse-ambiguous", "unknown"], ["libz.a", "retained_in_map", "dpkg"]], "components": []}` | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [["libdup.a", "parse-ambiguous", "unknown"], ["libz.a", "retained_in_map", "dpkg"]], "components": [], "reason": "ambiguous archive input(s): ['/tmp/libdup.a']"}` | yes | no / no |
| space-path | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [], "components": []}` | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [], "components": [], "reason": "archive member lines not parseable: ['/tmp/sp ace/libfoo.a(foo.o)   /tmp/ccrQ52eU.o (foo_add)']"}` | yes | no / no |
| broken-map | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [], "components": []}` | `{"attach_state": "parse-ambiguous", "status": "parse-ambiguous", "parse_status": "parse-ambiguous", "inputs": [], "components": [], "reason": "map truncated, damaged or not for this output (last line is not its OUTPUT(...))"}` | yes | no / yes (hint 1.2.13) |
| not-debian12 | `{"attach_state": "not-assessed", "status": "not-assessed", "parse_status": null, "inputs": [], "components": [], "reason_prefix": "build stage observed as ubuntu"}` | `{"attach_state": "not-assessed", "status": "not-assessed", "parse_status": null, "inputs": [], "components": [], "reason": "build stage observed as ubuntu 23.04"}` | yes | no / yes (hint 1.2.13) |
| no-record | `{"attach_state": null, "status": null, "parse_status": null, "inputs": null, "components": []}` | `{"attach_state": null, "status": null, "parse_status": null, "inputs": null, "components": [], "reason": null}` | yes | no / yes (hint 1.2.13) |

Cases fully matching: 17/17. `build_record_missing` as expected: yes. Distinct output hashes: 17/17.

Gate invariance: with build records pass=False, without pass=False; blocking sets identical: yes (53 / 53 blocking). Grype matches on build-record components: 0, in warn: 0 (all in warn: yes).

Blocking with build records: `[["CVE-2025-13151", "libtasn1-6", "4.19.0-2+deb12u1"], ["CVE-2025-6020", "libpam-modules", "1.5.2-6+deb12u2"], ["CVE-2025-6020", "libpam-modules-bin", "1.5.2-6+deb12u2"], ["CVE-2025-6020", "libpam-runtime", "1.5.2-6+deb12u2"], ["CVE-2025-6020", "libpam0g", "1.5.2-6+deb12u2"], ["CVE-2025-69720", "libtinfo6", "6.4-4"], ["CVE-2025-69720", "ncurses-base", "6.4-4"], ["CVE-2025-69720", "ncurses-bin", "6.4-4"], ["CVE-2026-102010", "gcc-12-base", "12.2.0-14+deb12u1"], ["CVE-2026-102010", "libgcc-s1", "12.2.0-14+deb12u1"], ["CVE-2026-102010", "libstdc++6", "12.2.0-14+deb12u1"], ["CVE-2026-136270", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-136270", "libc6", "2.36-9+deb12u14"], ["CVE-2026-146837", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-146837", "libc6", "2.36-9+deb12u14"], ["CVE-2026-146838", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-146838", "libc6", "2.36-9+deb12u14"], ["CVE-2026-148636", "perl-base", "5.36.0-7+deb12u4"], ["CVE-2026-19499", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-19499", "libc6", "2.36-9+deb12u14"], ["CVE-2026-41992", "gzip", "1.12-1"], ["CVE-2026-53613", "bsdutils", "1:2.38.1-5+deb12u3"], ["CVE-2026-53613", "libblkid1", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "libmount1", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "libsmartcols1", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "libuuid1", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "mount", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "util-linux", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "util-linux-extra", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "bsdutils", "1:2.38.1-5+deb12u3"], ["CVE-2026-53615", "libblkid1", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "libmount1", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "libsmartcols1", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "libuuid1", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "mount", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "util-linux", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "util-linux-extra", "2.38.1-5+deb12u3"], ["CVE-2026-5435", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-5435", "libc6", "2.36-9+deb12u14"], ["CVE-2026-54369", "libacl1", "2.3.1-3"], ["CVE-2026-54370", "libacl1", "2.3.1-3"], ["CVE-2026-5450", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-5450", "libc6", "2.36-9+deb12u14"], ["CVE-2026-5928", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-5928", "libc6", "2.36-9+deb12u14"], ["CVE-2026-82560", "perl-base", "5.36.0-7+deb12u4"], ["CVE-2026-84243", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-84243", "libc6", "2.36-9+deb12u14"], ["CVE-2026-85091", "zlib1g", "1:1.2.13.dfsg-1"], ["CVE-2026-9538", "perl-base", "5.36.0-7+deb12u4"], ["CVE-2026-95619", "gcc-12-base", "12.2.0-14+deb12u1"], ["CVE-2026-95619", "libgcc-s1", "12.2.0-14+deb12u1"], ["CVE-2026-95619", "libstdc++6", "12.2.0-14+deb12u1"]]`

Blocking without build records: `[["CVE-2025-13151", "libtasn1-6", "4.19.0-2+deb12u1"], ["CVE-2025-6020", "libpam-modules", "1.5.2-6+deb12u2"], ["CVE-2025-6020", "libpam-modules-bin", "1.5.2-6+deb12u2"], ["CVE-2025-6020", "libpam-runtime", "1.5.2-6+deb12u2"], ["CVE-2025-6020", "libpam0g", "1.5.2-6+deb12u2"], ["CVE-2025-69720", "libtinfo6", "6.4-4"], ["CVE-2025-69720", "ncurses-base", "6.4-4"], ["CVE-2025-69720", "ncurses-bin", "6.4-4"], ["CVE-2026-102010", "gcc-12-base", "12.2.0-14+deb12u1"], ["CVE-2026-102010", "libgcc-s1", "12.2.0-14+deb12u1"], ["CVE-2026-102010", "libstdc++6", "12.2.0-14+deb12u1"], ["CVE-2026-136270", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-136270", "libc6", "2.36-9+deb12u14"], ["CVE-2026-146837", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-146837", "libc6", "2.36-9+deb12u14"], ["CVE-2026-146838", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-146838", "libc6", "2.36-9+deb12u14"], ["CVE-2026-148636", "perl-base", "5.36.0-7+deb12u4"], ["CVE-2026-19499", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-19499", "libc6", "2.36-9+deb12u14"], ["CVE-2026-41992", "gzip", "1.12-1"], ["CVE-2026-53613", "bsdutils", "1:2.38.1-5+deb12u3"], ["CVE-2026-53613", "libblkid1", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "libmount1", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "libsmartcols1", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "libuuid1", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "mount", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "util-linux", "2.38.1-5+deb12u3"], ["CVE-2026-53613", "util-linux-extra", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "bsdutils", "1:2.38.1-5+deb12u3"], ["CVE-2026-53615", "libblkid1", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "libmount1", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "libsmartcols1", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "libuuid1", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "mount", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "util-linux", "2.38.1-5+deb12u3"], ["CVE-2026-53615", "util-linux-extra", "2.38.1-5+deb12u3"], ["CVE-2026-5435", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-5435", "libc6", "2.36-9+deb12u14"], ["CVE-2026-54369", "libacl1", "2.3.1-3"], ["CVE-2026-54370", "libacl1", "2.3.1-3"], ["CVE-2026-5450", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-5450", "libc6", "2.36-9+deb12u14"], ["CVE-2026-5928", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-5928", "libc6", "2.36-9+deb12u14"], ["CVE-2026-82560", "perl-base", "5.36.0-7+deb12u4"], ["CVE-2026-84243", "libc-bin", "2.36-9+deb12u14"], ["CVE-2026-84243", "libc6", "2.36-9+deb12u14"], ["CVE-2026-85091", "zlib1g", "1:1.2.13.dfsg-1"], ["CVE-2026-9538", "perl-base", "5.36.0-7+deb12u4"], ["CVE-2026-95619", "gcc-12-base", "12.2.0-14+deb12u1"], ["CVE-2026-95619", "libgcc-s1", "12.2.0-14+deb12u1"], ["CVE-2026-95619", "libstdc++6", "12.2.0-14+deb12u1"]]`

## M2. Version hints on the measurement-A corpus (post-hoc, descriptive)

_An upstream version string is a hint about the source release. It does not show the distro revision, backports, or whether a vulnerable function is present; in measurement A, assuming the right upstream version, 43 of 46 backport-fixed pairs and 64 of 183 pairs without the vulnerable code still matched. Hints are not used for CVE matching._

### 1. 116 binaries

- binaries with a hint or conflicting hints: 27/116 = 0.23
- presence findings by hint status: {'no hint': 62, 'hint': 27} (of 89)
- false hints (library not in the linker map): 0/27 = 0.00
- single-version hints by misattribution check: {'not misattributed': 27} (of 27; evidence that could not be re-read and verified, reported as errors and not counted: none)

### 2–3. 108 target rows

| rows | exact | wrong | conflicting | no hint | presence miss |
|---|---|---|---|---|---|
| all 108 | 26 | 0 | 0 | 62 | 20 |
| presence detected (88) | 26 | 0 | 0 | 62 | — |

### 4–5. Hint vs. cve-bin-tool 3.4 checkers (pilot run, reused)

| rows | hint: exact / wrong / conflicting / no hint / presence miss | baseline: exact / wrong / not detected |
|---|---|---|
| outside the DB (73) | 14 / 0 / 0 / 46 / 13 | 30 / 2 / 41 |
| all target rows (108) | 26 / 0 / 0 / 62 / 20 | 50 / 2 / 56 |

_An upstream version string is a hint about the source release. It does not show the distro revision, backports, or whether a vulnerable function is present; in measurement A, assuming the right upstream version, 43 of 46 backport-fixed pairs and 64 of 183 pairs without the vulnerable code still matched. Hints are not used for CVE matching._

### 6. Per library

| library | target rows | exact | wrong | conflicting | no hint | presence miss |
|---|---|---|---|---|---|---|
| zlib | 12 | 12 | 0 | 0 | 0 | 0 |
| mbedtls | 12 | 2 | 0 | 0 | 9 | 1 |
| sqlite | 9 | 0 | 0 | 0 | 0 | 9 |
| expat | 12 | 12 | 0 | 0 | 0 | 0 |
| lz4 | 8 | 0 | 0 | 0 | 2 | 6 |
| zstd | 8 | 0 | 0 | 0 | 8 | 0 |
| pcre2 | 12 | 0 | 0 | 0 | 12 | 0 |
| libyaml | 8 | 0 | 0 | 0 | 8 | 0 |
| json-c | 6 | 0 | 0 | 0 | 4 | 2 |
| c-ares | 9 | 0 | 0 | 0 | 7 | 2 |
| nghttp2 | 12 | 0 | 0 | 0 | 12 | 0 |
| libmodbus | 0 | 0 | 0 | 0 | 0 | 0 |

### 7. All 1392 library decisions

Hints (incl. conflicting) on the target library: 26; on a non-target library in the map (not evaluable): 1; on a library not in the map (false): 0.

| control binary | libraries in its map | hints |
|---|---|---|
| bullseye/bin/none/hello.stripped | — | none |
| trixie/bin/none/hello.stripped | — | none |
| trixie/bin/neg-brotli/brotli_app.stripped | — | none |
| trixie/bin/neg-libxml2/libxml2_app.stripped | zlib | [{"library": "zlib", "status": "hint", "version": "1.3.1", "in_map": true}] |
| trixie/bin/neg-bearssl/bearssl_app.stripped | — | none |
| trixie/bin/neg-jansson/jansson_app.stripped | — | none |
| trixie/bin/neg-lzo2/lzo2_app.stripped | — | none |
| trixie/bin/neg-lmdb/lmdb_app.stripped | — | none |

### 8. Target-component exactness: 26/26 = 1.00 (exact over target rows with a hint or conflicting hints)

