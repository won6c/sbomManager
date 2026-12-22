"""Offline unit tests for src/devsecops (no Docker, no network)."""
import json
from datetime import date

import pytest

from devsecops import drift, gate, merge, plugins
from devsecops.presence import Finding, component


def syft_comp(name, version, purl, found_by="python-installed-package-cataloger", path=None):
    c = {"type": "library", "bom-ref": f"{name}-{version}", "name": name, "version": version, "purl": purl,
         "properties": [{"name": "syft:package:foundBy", "value": found_by}]}
    if path:
        c["properties"].append({"name": "syft:location:0:path", "value": path})
    return c


def doc(*comps):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(comps)}


ZLIB_IN_HELPER = component(Finding("zlib", "/app/helper", "ab" * 32, "data", ["1.2.11", "1.2.12"]))


# ---------------------------------------------------------------- presence

def test_presence_component_has_no_version_and_generic_purl():
    c = ZLIB_IN_HELPER
    assert "version" not in c
    assert c["purl"] == "pkg:generic/zlib"
    assert merge.prop(c, "devsecops:version_status") == "unknown"
    assert merge.is_presence(c)


# ---------------------------------------------------------------- merge

def test_merge_keeps_presence_out_of_grype_input():
    syft = doc(syft_comp("requests", "2.31.0", "pkg:pypi/requests@2.31.0"))
    full, grype, stats = merge.merge(syft, {"components": [ZLIB_IN_HELPER], "elf_files_scanned": 3})
    assert {c["name"] for c in full["components"]} == {"requests", "zlib"}
    assert [c["name"] for c in grype["components"]] == ["requests"]
    assert stats["presence_added"] == 1


def test_merge_skips_library_syft_already_reports_at_same_file():
    syft = doc(syft_comp("zlib", "1.2.13", "pkg:generic/zlib@1.2.13", "binary-classifier-cataloger", "/app/helper"))
    full, _, stats = merge.merge(syft, {"components": [ZLIB_IN_HELPER]})
    assert stats["presence_already_in_syft"] == 1
    assert len(full["components"]) == 1


def test_grype_input_drops_versionless_and_crypto():
    assert not merge.grype_eligible({"name": "x", "purl": "pkg:pypi/x"})
    assert not merge.grype_eligible({"type": "cryptographic-asset", "name": "AES", "version": "1"})


# ---------------------------------------------------------------- drift

def test_identity_drops_only_the_version():
    assert drift.identity("pkg:deb/debian/zlib1g@1:1.2.13?distro=debian-12&arch=amd64") == \
        "pkg:deb/debian/zlib1g?arch=amd64&distro=debian-12"
    assert drift.identity("pkg:pypi/Zope_Interface@6.0") == "pkg:pypi/zope-interface"   # PURL spec pypi rule
    assert drift.identity("pkg:generic/OpenSSL@3.0") == "pkg:generic/OpenSSL"           # case kept elsewhere
    assert drift.identity("pkg:golang/github.com/a/b@v1.2.3#sub/dir") == "pkg:golang/github.com/a/b#sub/dir"


def test_presence_never_joins_a_source_component():
    src = doc(syft_comp("zlib", "1.2.13", "pkg:generic/zlib@1.2.13"))
    res = drift.compare(src, doc(ZLIB_IN_HELPER))
    cls = sorted(e["class"] for e in res["entries"])
    assert cls == ["source-only", "static-linked"]


def classes(res):
    return {(e.get("identity") or e.get("name")): e["class"] for e in res["entries"]}


def test_drift_classes():
    src = doc(syft_comp("requests", "2.31.0", "pkg:pypi/requests@2.31.0"),
              syft_comp("flask", "3.0.0", "pkg:pypi/flask@3.0.0"),
              syft_comp("pytest", "8.0.0", "pkg:pypi/pytest@8.0.0"),
              syft_comp("leftpad", "1.0.0", "pkg:pypi/leftpad@1.0.0"),
              {"type": "library", "name": "vendored-thing", "version": "1"})
    art = doc(syft_comp("requests", "2.31.0", "pkg:pypi/requests@2.31.0"),
              syft_comp("flask", "3.0.2", "pkg:pypi/flask@3.0.2"),
              syft_comp("musl", "1.2.5", "pkg:apk/alpine/musl@1.2.5", "apk-db-cataloger"),
              syft_comp("gunicorn", "22.0.0", "pkg:pypi/gunicorn@22.0.0"),
              ZLIB_IN_HELPER)
    res = drift.compare(src, art, {"source_only_expected": ["pkg:pypi/pytest"]})
    c = classes(res)
    assert "pkg:pypi/requests" not in c                     # same on both sides
    assert c["pkg:pypi/flask"] == "version-mismatch"
    assert c["pkg:apk/alpine/musl"] == "base-os"
    assert c["pkg:pypi/gunicorn"] == "artifact-only"
    assert c["pkg:generic/zlib"] == "static-linked"
    assert c["pkg:pypi/pytest"] == "dev-or-build"
    assert c["pkg:pypi/leftpad"] == "source-only"
    assert c["vendored-thing"] == "unresolved"              # no purl: never joined by name
    # review = flask, gunicorn, zlib, leftpad, vendored-thing
    assert res["review"] == 5


def test_drift_never_joins_by_name():
    src = doc({"type": "library", "name": "zlib", "version": "1.2.13"})
    art = doc({"type": "library", "name": "zlib", "version": "1.2.13"})
    assert [e["class"] for e in drift.compare(src, art)["entries"]] == ["unresolved", "unresolved"]


# ---------------------------------------------------------------- gate

def match(cve, sev, name, version, purl):
    return {"vulnerability": {"id": cve, "severity": sev, "fix": {"versions": ["9"]}},
            "artifact": {"name": name, "version": version, "purl": purl}}


def test_gate_blocks_only_versioned_high():
    g = {"matches": [match("CVE-1", "High", "flask", "3.0.2", "pkg:pypi/flask@3.0.2"),
                     match("CVE-2", "Medium", "flask", "3.0.2", "pkg:pypi/flask@3.0.2"),
                     match("CVE-3", "Critical", "zlib", "", "pkg:generic/zlib")]}
    r = gate.evaluate(g)
    assert not r["pass"]
    assert [b["id"] for b in r["block"]] == ["CVE-1"]
    assert {w["id"] for w in r["warn"]} == {"CVE-2", "CVE-3"}


def test_gate_ignore_expires():
    g = {"matches": [match("CVE-1", "High", "flask", "3.0.2", "pkg:pypi/flask@3.0.2")]}
    ign = [{"id": "CVE-1", "reason": "not reachable, ticket 12", "expires": "2027-01-01"}]
    assert gate.evaluate(g, ign, today=date(2026, 12, 15))["pass"]
    assert not gate.evaluate(g, ign, today=date(2027, 1, 2))["pass"]


# ---------------------------------------------------------------- plugins

def test_sarif_check():
    ok = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": [
        {"message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a"}}}]}]}]}
    assert plugins.check_sarif(ok) == []
    bad = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": [{"message": {"text": "m"}}]}]}
    assert any("no location" in e for e in plugins.check_sarif(bad))


def test_config_requires_digest_pin(tmp_path):
    p = tmp_path / "c.json"
    p.write_text('{"plugins": [{"name": "x", "input": "source", "run_on": ["pr"], "version": "1", '
                 '"image": "foo:latest", "argv": [], "outputs": {"sarif": "x.sarif"}}]}')
    with pytest.raises(ValueError, match="digest"):
        plugins.load_config(str(p))


@pytest.mark.parametrize("extra, message", [
    ({"network": "host"}, "network"), ({"network": "container:db"}, "network"),
    ({"fetch": {"url": "http://rules.example/r.yml", "as": "r.yml"}}, "https"),
    ({"fetch": {"url": "https://rules.example/r.yml", "as": "../r.yml"}}, "file name"),
])
def test_config_with_unsafe_network_or_rule_fetch_is_refused(tmp_path, extra, message):
    p = tmp_path / "plugins.json"
    p.write_text(json.dumps({"plugins": [{"name": "x", "input": "source", "run_on": ["pr"], "version": "1",
                                          "image": "i@sha256:0", "argv": [], "outputs": {"sarif": "x.sarif"},
                                          **extra}]}))
    with pytest.raises(ValueError, match=message):
        plugins.load_config(str(p))


def test_oversized_rule_file_is_a_failed_plugin_not_a_crash(tmp_path, monkeypatch):
    def too_big(url, max_bytes, **kw):
        raise plugins.FetchError("cap-exceeded", f"{url}: over {max_bytes} bytes")
    monkeypatch.setattr(plugins, "get_bytes", too_big)
    p = {"name": "x", "input": "source", "run_on": ["pr"], "image": "i@sha256:0", "version": "1", "argv": [],
         "outputs": {"sarif": "x.sarif"}, "fetch": {"url": "https://rules.example/r.yml", "as": "r.yml"}}
    env = plugins.run(p, str(tmp_path), str(tmp_path / "out"), "pr", docker="/bin/false")
    assert env["status"] == "failed" and "cap-exceeded" in env["errors"][0]


def test_shipped_plugin_config_is_valid():
    from pathlib import Path
    cfg = Path(__file__).resolve().parents[2] / "ci" / "plugins.json"
    assert {p["name"] for p in plugins.load_config(str(cfg))} == {"semgrep", "gitleaks", "trivy-config"}


def test_skipped_when_event_not_listed(tmp_path):
    p = {"name": "x", "input": "source", "run_on": ["nightly"], "image": "i@sha256:0", "version": "1",
         "argv": [], "outputs": {"sarif": "x.sarif"}}
    env = plugins.run(p, str(tmp_path), str(tmp_path / "out"), "pr", docker="/bin/false")
    assert env["status"] == "skipped" and env["tool_version"] == "1"


def test_cyclonedx_schema_validation():
    assert plugins.check_cyclonedx(doc(ZLIB_IN_HELPER)) == []
    assert plugins.check_cyclonedx({**doc(), "specVersion": "1.5"})
    bad = doc({"type": "not-a-type", "name": "x"})
    assert any("schema" in e for e in plugins.check_cyclonedx(bad))


def test_gate_warns_on_binary_heuristic_versions():
    py = syft_comp("python", "3.12.16", "pkg:generic/python@3.12.16", "binary-classifier-cataloger")
    full, _, _ = merge.merge(doc(py), {"components": []})
    g = {"matches": [match("CVE-7", "High", "python", "3.12.16", "pkg:generic/python@3.12.16")]}
    r = gate.evaluate(g, sbom=full)
    assert r["pass"] and r["warn"][0]["why"].startswith("version not from package metadata")
    assert not gate.evaluate(g)["pass"]


def test_gate_only_fixed_warns_on_unfixed():
    m = match("CVE-9", "Critical", "libc6", "2.36", "pkg:deb/debian/libc6@2.36")
    m["vulnerability"]["fix"] = {"versions": []}
    assert gate.evaluate({"matches": [m]}, only_fixed=True)["pass"]
    assert not gate.evaluate({"matches": [m]})["pass"]          # default: unfixed still blocks


def test_drift_groups_unresolved_by_name_and_version():
    art = doc(*[{"type": "application", "name": "Simple Launcher", "version": "1.1"} for _ in range(3)])
    res = drift.compare(doc(), art)
    assert len(res["entries"]) == 1 and res["entries"][0]["count"] == 3
    assert res["summary"] == {"unresolved": 3} and res["review"] == 3


def test_presence_skips_package_owned_files(tmp_path):
    import io
    import tarfile
    from devsecops.presence import package_owned
    from binsbom.source import open_source
    t = tmp_path / "rootfs.tar"
    with tarfile.open(t, "w") as tf:
        def add(name, data):
            ti = tarfile.TarInfo(name); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
        add("var/lib/dpkg/info/zlib1g:amd64.list", b"/.\n/lib/x86_64-linux-gnu/libz.so.1.2.13\n")
        add("var/lib/dpkg/info/foo.list", b"/lib/x86_64-linux-gnu/libfoo.so.1\n")
        add("lib/apk/db/installed", b"P:musl\nF:lib\nR:ld-musl-x86_64.so.1\n")
        add("usr/lib/x86_64-linux-gnu/libz.so.1.2.13", b"\x7fELF")       # merged /usr: only the /usr copy exists
        add("lib/x86_64-linux-gnu/libfoo.so.1", b"\x7fELF")              # not merged: /lib file exists
        add("usr/lib/x86_64-linux-gnu/libfoo.so.1", b"\x7fELF")          # unrelated /usr file, same name
    owned = package_owned(open_source(f"tar:{t}"))
    assert "/usr/lib/x86_64-linux-gnu/libz.so.1.2.13" in owned
    assert "/lib/x86_64-linux-gnu/libfoo.so.1" in owned
    assert "/usr/lib/x86_64-linux-gnu/libfoo.so.1" not in owned        # no alias when /lib file exists
    assert "/lib/ld-musl-x86_64.so.1" in owned
    assert "/usr/local/bin/zhelper" not in owned


def test_gate_provenance_fails_closed_on_shared_purl():
    meta = syft_comp("zlib", "1.3", "pkg:generic/zlib@1.3", "apk-db-cataloger")
    heur = syft_comp("zlib", "1.3", "pkg:generic/zlib@1.3", "binary-classifier-cataloger")
    full, _, _ = merge.merge(doc(meta, heur), {"components": []})
    g = {"matches": [match("CVE-8", "High", "zlib", "1.3", "pkg:generic/zlib@1.3")]}
    assert not gate.evaluate(g, sbom=full)["pass"]


def test_gate_unknown_provenance_without_purl_warns():
    c = {"type": "library", "name": "thing", "version": "2.0"}          # no foundBy, no purl
    full, _, _ = merge.merge(doc(c), {"components": []})
    g = {"matches": [match("CVE-9", "High", "thing", "2.0", "")]}
    r = gate.evaluate(g, sbom=full)
    assert r["pass"] and len(r["warn"]) == 1


def test_fix_state_shown_never_relaxes():
    m = match("CVE-10", "High", "libc6", "2.36", "pkg:deb/debian/libc6@2.36")
    m["vulnerability"]["fix"] = {"versions": [], "state": "wont-fix"}
    m["vulnerability"]["namespace"] = "debian:distro:debian:12"
    r = gate.evaluate({"matches": [m]})
    assert not r["pass"] and r["block"][0]["fix_state"] == "wont-fix"
    assert r["fix_state_critical_high"] == {"wont-fix": 1}
    assert "wont-fix" in gate.markdown(r)


def test_coverage_three_tiers():
    comps = [syft_comp("requests", "2.31.0", "pkg:pypi/requests@2.31.0"),
             syft_comp("flask", "3.0.2", "pkg:pypi/flask@3.0.2"),
             syft_comp("Simple Launcher", "1.1", None, "pe-binary-package-cataloger"),
             ZLIB_IN_HELPER]
    comps[2].pop("purl")
    full, _, _ = merge.merge(doc(*comps[:3]), {"components": [ZLIB_IN_HELPER]})
    g = {"matches": [match("CVE-1", "Medium", "flask", "3.0.2", "pkg:pypi/flask@3.0.2")]}
    cov = gate.evaluate(g, sbom=full)["coverage"]
    assert cov["matched"]["count"] == 1
    assert cov["no_match"]["count"] == 1                      # requests
    assert cov["coverage_unknown"]["count"] == 1              # no purl, no cpe
    assert cov["not_assessed"]["items"] == [{"component": "pkg:generic/zlib", "name": "zlib", "why": "presence only"}]


def test_coverage_distro_without_feed_is_unknown():
    ow = syft_comp("dnsmasq", "2.93-r1", "pkg:apk/openwrt/dnsmasq@2.93-r1?arch=x86_64&distro=openwrt-25.12.6",
                   "apk-db-cataloger")
    al = syft_comp("musl", "1.2.5-r0", "pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=alpine-3.21.0",
                   "apk-db-cataloger")
    full, _, _ = merge.merge(doc(ow, al), {"components": []})
    g = {"matches": [match("CVE-2", "High", "dnsmasq", "2.93-r1", ow["purl"])]}
    cov = gate.evaluate(g, sbom=full)["coverage"]
    assert cov["coverage_unknown"]["count"] == 1 and "openwrt" in cov["coverage_unknown"]["items"][0]["why"]
    assert "has CPE matches" in cov["coverage_unknown"]["items"][0]["why"]
    assert cov["no_match"]["count"] == 1                       # alpine has a feed
    m = match("CVE-3", "High", "dnsmasq", "2.93-r1", ow["purl"])
    m["vulnerability"]["namespace"] = "nvd:cpe"
    r = gate.evaluate({"matches": [m]}, sbom=full)
    assert not r["pass"] and "backport status unknown" in r["block"][0]["basis"]   # still blocks
    assert "fail closed" in gate.markdown(r)


def test_db_load_accepts_gzip(tmp_path):
    import gzip as _gz
    from binsbom import db as dbmod
    p = tmp_path / "db.json.gz"
    p.write_bytes(_gz.compress(b'{"patterns": []}'))
    assert dbmod.load(str(p)) == {"patterns": []}
