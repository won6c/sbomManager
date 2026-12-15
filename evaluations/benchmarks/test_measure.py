"""Scorer for the pre-registered DevSecOps measurements, on synthetic data only."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("measure", ROOT / "evaluations/devsecops/measure.py")
measure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(measure)
NM = json.loads((ROOT / "evaluations/devsecops/name_map.json").read_text())
LIBS = ["zlib", "mbedtls", "sqlite"]


def sbom(*comps):
    return {"components": [dict(c) for c in comps]}


def test_norm_version():
    assert measure.norm_version("v1.3.1") == "1.3.1"
    assert measure.norm_version("1:1.2.13.dfsg-1+deb12u1") == "1.2.13.dfsg"
    assert measure.norm_version("2.28.3-1") == "2.28.3"
    assert measure.norm_version(None) is None


def test_map_libraries_uses_aliases_only():
    s = sbom({"type": "library", "name": "libz", "version": "1.3"}, {"type": "library", "name": "zlib-ng", "version": "2"},
             {"type": "file", "name": "zlib"}, {"type": "library", "name": "mbedtls"})
    assert measure.map_libraries(s, NM["aliases"]) == {"zlib": {"1.3"}, "mbedtls": set()}


def test_score_a_counts_every_unit():
    rows = [{"path": "a", "library": "zlib", "target_row": True, "libraries_in_map": ["zlib"]},
            {"path": "b", "library": "mbedtls", "target_row": True, "libraries_in_map": ["mbedtls", "zlib"]},
            {"path": "n", "library": "hello", "target_row": False, "libraries_in_map": []}]
    rep = {"t": {"a": {"zlib": {"1.3"}}, "b": {"mbedtls": set(), "sqlite": {"3"}}, "n": None}}
    r = measure.score_a(rows, rep, {"a": "1.3", "b": "2.28.0"}, LIBS)["t"]
    assert r["recall"] == (2, 2)
    assert (r["tp"], r["fp"], r["fn"], r["tn"]) == (2, 1, 1, 5)
    assert r["precision"] == (2, 3) and r["false_report_rate"] == (1, 6)
    assert r["binaries_with_false_report"] == (1, 3) and r["failed"] == ["n"]
    assert r["version"] == {"exact": 1, "no version": 1}


def test_score_cves_unknown_kept_apart():
    rows = [{"path": "a", "target_row": True}]
    labels = {"a": {"CVE-1": "Affected", "CVE-2": "Fixed", "CVE-3": "Not Affected (vulnerable_code_not_in_execute_path)",
                    "CVE-4": "Unknown (no Debian record)"}}
    r = measure.score_cves(rows, {"t": {"a": {"CVE-1", "CVE-4"}}}, labels)["t"]
    assert r["Affected reported"] == 1 and r["Fixed reported"] == 0 and r["Not Affected total"] == 1
    assert r["Unknown reported"] == 1 and r["Unknown total"] == 1


def test_grype_cves_includes_related_ids():
    g = {"matches": [{"artifact": {"name": "libz"}, "vulnerability": {"id": "GHSA-x"},
                      "relatedVulnerabilities": [{"id": "CVE-9"}]},
                     {"artifact": {"name": "openssl"}, "vulnerability": {"id": "CVE-8"}}]}
    assert measure.grype_cves_for(g, "zlib", NM["aliases"]) == {"GHSA-x", "CVE-9"}


def test_score_b_pair_primary_and_baselines():
    labels = {"constructed": [{"identity": "pkg:generic/zlib", "class": "static-linked", "location_endswith": "usr/local/bin/helper"},
                              {"identity": "pkg:pypi/requests", "class": "version-mismatch"}],
              "rules": [{"predicate": "purl_type in [deb]", "class": "base-os"}, {"predicate": "no purl", "class": "unresolved"}],
              "must_not": [{"class": "source-only"}], "policy": {}}
    drift = {"entries": [
        {"identity": "pkg:generic/zlib", "class": "static-linked", "locations": ["/usr/local/bin/helper"]},
        {"identity": "pkg:pypi/requests", "class": "artifact-only", "locations": []},
        {"identity": "pkg:deb/debian/libc6", "class": "base-os"},
        {"identity": None, "name": "Simple Launcher", "class": "unresolved"},
        {"identity": "pkg:pypi/idna", "class": "source-only"}]}
    aug = {"componentVersions": {"zlib": {"added": [{}], "removed": []}, "requests": {"added": [{}], "removed": [{}]}}}
    syft_only = {"componentVersions": {"requests": {"added": [{}], "removed": [{}]}}}
    r = measure.score_b_pair(drift, labels, aug, syft_only)
    assert [(i["ok"], i["cyclonedx_diff_augmented"], i["cyclonedx_diff_syft_only"]) for i in r["items"]] == \
        [(True, True, False), (False, True, True)]
    assert r["unlabelled_review"] == [{"class": "source-only", "identity": "pkg:pypi/idna"}]
    assert r["must_not_violations"] == [{"class": "source-only"}]


def test_frozen_inputs_are_consistent():
    m = json.loads((ROOT / "evaluations/devsecops/manifest_a.json").read_text())
    assert m["units"] == {"binaries": 116, "target_rows": 108, "library_decisions": 1392,
                          "positive_decisions": 109, "negative_decisions": 1283}
    for pair in (ROOT / "evaluations/devsecops/pairs").iterdir():
        lab = json.loads((pair / "labels.json").read_text())
        for r in lab["rules"]:   # every predicate is one the scorer understands
            measure._rule_covers({"identity": None, "class": "x"}, [r], lab)


def test_score_b_checks_versions_and_unresolved_by_name():
    labels = {"constructed": [{"identity": "pkg:pypi/requests", "class": "version-mismatch", "source_version": "2.31.0",
                               "artifact_version": "2.32.3"},
                              {"identity": None, "name": "Simple Launcher", "class": "unresolved", "count": 6, "side": "artifact"}],
              "rules": [], "must_not": [], "policy": {}}
    good = {"entries": [{"identity": "pkg:pypi/requests", "class": "version-mismatch", "versions": ["2.32.3"],
                         "source_versions": ["2.31.0"]},
                        {"identity": None, "name": "Simple Launcher", "class": "unresolved", "count": 6, "side": "artifact"}]}
    assert all(i["ok"] for i in measure.score_b_pair(good, labels, None, None)["items"])
    bad = {"entries": [{"identity": "pkg:pypi/requests", "class": "version-mismatch", "versions": ["2.32.4"],
                        "source_versions": ["2.31.0"]},
                       {"identity": None, "name": "Simple Launcher", "class": "unresolved", "count": 5}]}
    assert not any(i["ok"] for i in measure.score_b_pair(bad, labels, None, None)["items"])


def test_score_cves_counts_ids_without_label():
    r = measure.score_cves([{"path": "a", "target_row": True}], {"t": {"a": {"CVE-1", "CVE-7"}}},
                           {"a": {"CVE-1": "Affected"}})["t"]
    assert r["no truth label reported"] == 1 and r["Affected reported"] == 1


def test_score_cves_failed_scan_is_not_empty():
    r = measure.score_cves([{"path": "a", "target_row": True}], {"t": {"a": None}}, {"a": {"CVE-1": "Affected"}})["t"]
    assert r["failed scans"] == 1 and "Affected total" not in r
