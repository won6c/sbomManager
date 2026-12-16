"""Matching without Grype: Debian tracker rules, Alpine secdb, and the cross-check causes."""
import pytest

from devsecops.vulnmatch import build_db, compare, match

TRACKER = {
    "zlib": {
        "CVE-A": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "1:1.2.13.dfsg-1+deb12u1", "urgency": "high"}}},
        "CVE-B": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "0", "urgency": "unimportant"}}},
        "CVE-C": {"releases": {"bookworm": {"status": "open", "urgency": "low", "nodsa": "Minor issue"}}},
        "CVE-D": {"releases": {"bookworm": {"status": "open", "urgency": "end-of-life"}}},
        "CVE-E": {"releases": {"bookworm": {"status": "open", "urgency": "not yet assigned"}}},
        "CVE-F": {"releases": {"bookworm": {"status": "undetermined", "urgency": "not yet assigned"}}},
        "TEMP-0000000-ABC": {"releases": {"bookworm": {"status": "open", "urgency": "unimportant"}}},
        "CVE-OLD": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "1:1.2.11.dfsg-1", "urgency": "medium"}}},
        "CVE-TRIXIE": {"releases": {"trixie": {"status": "open", "urgency": "high"}}},
    },
    "linux": {"CVE-K": {"releases": {"bookworm": {"status": "open", "urgency": "high"}}}},
}
SECDB = [{"distroversion": "v3.20", "packages": [
    {"pkg": {"name": "zlib", "secfixes": {"1.3.1-r0": ["CVE-2023-45853"], "0": ["CVE-2018-25032"],
                                          "1.2.12-r2": ["CVE-2022-37434 (note)"]}}}]}]


def sbom(*purls):
    comps = []
    for p in purls:
        name, ver = p.split("/")[-1].split("?")[0].split("@")
        from urllib.parse import unquote
        comps.append({"name": name, "version": unquote(ver), "purl": p})
    return {"components": comps}


@pytest.fixture(scope="module")
def db():
    return build_db(TRACKER, SECDB)


def ids(r, key="matches"):
    return {m["vulnerability"]["id"]: m["vulnerability"]["fix"]["state"] for m in r[key]}


def test_debian_rules(db):
    r = match(sbom("pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&distro=debian-12.15"
                   "&upstream=zlib%401%3A1.2.13.dfsg-1"), db)
    assert ids(r) == {"CVE-A": "fixed", "CVE-C": "wont-fix", "CVE-D": "wont-fix", "CVE-E": "not-fixed"}
    assert [u["id"] for u in r["undetermined"]] == ["CVE-F"]           # never counted as affected
    assert ids(r, "temp") == {"TEMP-0000000-ABC": "not-fixed"}          # listed apart
    m = next(x for x in r["matches"] if x["vulnerability"]["id"] == "CVE-A")
    assert m["vulnerability"]["fix"]["versions"] == ["1:1.2.13.dfsg-1+deb12u1"]
    assert m["matchDetails"][0]["searchedBy"]["package"] == {"name": "zlib", "version": "1:1.2.13.dfsg-1"}


def test_backport_fixed_version_is_not_matched(db):
    r = match(sbom("pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1%2Bdeb12u1?distro=debian-12.15&upstream=zlib"), db)
    assert "CVE-A" not in ids(r) and "CVE-OLD" not in ids(r)


def test_binnmu_uses_source_version(db):
    # binary 1:1.2.13.dfsg-1+b1 (binNMU) built from source 1:1.2.13.dfsg-1: compared on the source version
    r = match(sbom("pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1%2Bb1?distro=debian-12.15"
                   "&upstream=zlib%401%3A1.2.13.dfsg-1"), db)
    assert "CVE-A" in ids(r)


def test_kernel_headers_not_matched_and_other_distros_not_assessed(db):
    r = match(sbom("pkg:deb/debian/linux-libc-dev@6.1.0-1?distro=debian-12.15&upstream=linux",
                   "pkg:deb/ubuntu/zlib1g@1.2.13?distro=ubuntu-24.04&upstream=zlib",
                   "pkg:deb/debian/zlib1g@1.0?distro=debian-11.9&upstream=zlib"), db)
    assert r["matches"] == [] and r["kernel_headers"] == 1
    assert len(r["not_assessed"]) == 2


def test_alpine_secdb(db):
    old = match(sbom("pkg:apk/alpine/zlib@1.2.12-r1?arch=x86_64&distro=alpine-3.20.3"), db)
    assert ids(old) == {"CVE-2023-45853": "fixed", "CVE-2022-37434": "fixed"}   # "0" entries never match
    new = match(sbom("pkg:apk/alpine/zlib@1.3.1-r0?arch=x86_64&distro=alpine-3.20.3"), db)
    assert ids(new) == {}
    other = match(sbom("pkg:apk/alpine/zlib@1.2.12-r1?distro=alpine-3.19.1"), db)
    assert other["matches"] == [] and other["not_assessed"]


def test_bad_version_is_not_assessed_not_guessed(db):
    r = match(sbom("pkg:deb/debian/zlib1g@garbage?distro=debian-12.15&upstream=zlib%40garbage"), db)
    assert "CVE-A" not in ids(r) and any("not comparable" in n["why"] for n in r["not_assessed"])


def _g(name, ver, vid, state="fixed", src=None, purl="", fixed=None):
    return {"vulnerability": {"id": vid, "namespace": "debian:distro:debian:12",
                              "fix": {"state": state, "versions": [fixed] if fixed else []}},
            "artifact": {"name": name, "version": ver, "type": "deb", "purl": purl},
            "matchDetails": [{"searchedBy": {"package": {"name": src or name, "version": ver}}}]}


def test_compare_causes():
    ours = {"matches": [_g("a", "1", "CVE-1"), _g("a", "1", "CVE-NEW"), _g("a", "1", "CVE-HID"),
                        _g("a", "1", "CVE-D", "wont-fix")]}
    grype = {"matches": [_g("a", "1", "CVE-1"), _g("a", "1", "CVE-D", "not-fixed"),
                         _g("b", "1", "CVE-X", src="other-src", purl="pkg:deb/debian/b@1?upstream=bsrc")],
             "ignoredMatches": [_g("a", "1", "CVE-HID")]}
    recs = {("a", "CVE-1"): {"fixed": None}, ("a", "CVE-HID"): {"fixed": None}, ("a", "CVE-D"): {"fixed": None}}
    r = compare(ours, grype, recs)
    assert r["both"] == 2 and r["ours_only"] == 2 and r["grype_only"] == 1
    assert r["causes"] == {"grype-only:source-mapping": 1, "ours-only:data-coverage": 1,
                           "ours-only:grype-suppressed": 1}
    assert r["fix_state_pairs_on_agreement"] == {"fixed|fixed": 1, "wont-fix|not-fixed": 1}


def test_compare_ours_only_causes_need_evidence():
    # same record on both sides and still ours-only = a version comparison or rule differs: a person looks
    ours = {"matches": [_g("a", "1", "CVE-SAME", fixed="2"), _g("a", "1", "CVE-VAL", fixed="2"),
                        _g("a", "1", "CVE-UNAFF", fixed="2"), _g("abin", "1", "CVE-MAP", src="asrc", fixed="2")]}
    recs = {("a", "CVE-SAME"): {"kind": "affected", "fixed": "2"},
            ("a", "CVE-VAL"): {"kind": "affected", "fixed": "1"},
            ("a", "CVE-UNAFF"): {"kind": "unaffected", "fixed": None},
            ("abin", "CVE-MAP"): {"kind": "affected", "fixed": "2"}}      # Grype holds it under the binary name
    causes = {r["id"]: r["cause"] for r in compare(ours, {"matches": []}, recs)["disagreements"]}
    assert causes == {"CVE-SAME": "unexplained", "CVE-VAL": "data-value", "CVE-UNAFF": "data-value",
                      "CVE-MAP": "source-mapping"}
    assert {r["cause"] for r in compare(ours, {"matches": []})["disagreements"]} == {"unexplained"}


def test_compare_grype_only_causes_use_our_db():
    p = "pkg:deb/debian/{n}@1?distro=debian-12.15&upstream=zsrc"
    grype = {"matches": [_g(n, "1", c, src="zsrc", purl=p.format(n=n), fixed=f) for n, c, f in (
        ("z", "CVE-SAME", "2"), ("z", "CVE-VAL", "2"), ("z", "CVE-ZERO", "2"), ("z", "CVE-UND", None),
        ("z", "CVE-NONE", "2"))]}
    db = {"deb": {"bookworm": {"zsrc": {
        "CVE-SAME": {"status": "resolved", "fixed_version": "2"},
        "CVE-VAL": {"status": "resolved", "fixed_version": "3"},
        "CVE-ZERO": {"status": "resolved", "fixed_version": "0"},
        "CVE-UND": {"status": "undetermined", "fixed_version": None}}}}}
    causes = {r["id"]: r["cause"] for r in compare({"matches": []}, grype, {}, db)["disagreements"]}
    assert causes == {"CVE-SAME": "unexplained", "CVE-VAL": "data-value", "CVE-ZERO": "data-value",
                      "CVE-UND": "interpretation", "CVE-NONE": "data-coverage"}
    assert {r["cause"] for r in compare({"matches": []}, grype)["disagreements"]} == {"unexplained"}


def test_kernel_header_rules_follow_grype():
    from devsecops.vulnmatch import kernel_header
    assert kernel_header("linux-libc-dev", "linux") and not kernel_header("linux-libc-dev", "linux-signed-amd64")
    assert kernel_header("linux-headers-6.1.0-28-amd64", "linux")
    assert kernel_header("linux-headers-6.1.0-28-common", "linux-signed-amd64")
    assert kernel_header("linux-kbuild-6.1", "linux")
    assert kernel_header("linux-rt-headers-6.1", "linux")             # linux(-.*)?-headers-.*
    assert not kernel_header("linux-image-6.1.0-28-amd64", "linux")
    assert not kernel_header("linux-headers-x", "linux-headers-x")     # direct match: Grype does not ignore it
