"""Build records (buildinfo.py), the gate's warn-only allowlist, and version hints.

Fixtures are real: bundles written by scripts/buildinfo_wrap.sh with GNU ld 2.40 in a
snapshot-pinned Debian 12 image (fixtures/buildinfo/build/Dockerfile), and a recorded run
of the pinned Grype. No Docker or network at test time.
"""
import hashlib
import json
import shutil
from pathlib import Path


from devsecops import buildinfo, drift, gate, merge
from devsecops.presence import Finding, component, version_hint

FIX = Path(__file__).parent / "fixtures" / "buildinfo"
BUNDLES = FIX / "bundles"
NORMAL_BIN = FIX / "bin" / "normal"
# regenerate: load the frozen DB with scripts/grype_db_frozen.sh, then
GRYPE_REGEN = ("docker run --rm --network none -v grype-db-measure:/db -e GRYPE_DB_CACHE_DIR=/db "
               "-e GRYPE_DB_AUTO_UPDATE=false -v $PWD:/in:ro <grype image from ci/tools.lock.json> "
               "sbom:/in/grype_acceptance_sbom.json -o json")


def rec(case, i=0):
    return buildinfo.load_record(sorted((BUNDLES / case).iterdir())[i])


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


# ---------------------------------------------------------------- map parsing (M1 parser rows)

def test_normal_link_retains_dpkg_owned_zlib():
    r = rec("normal")
    assert r["status"] == "ok" and r["linker_version"].startswith("GNU ld") and not r["lto"]
    (z,) = [i for i in r["inputs"] if i["archive_path"].endswith("libz.a")]
    assert z["status"] == "retained_in_map" and z["retained_map_extent"] > 0
    assert z["owner"] == {"status": "dpkg", "binary_package": "zlib1g-dev", "arch": "amd64",
                          "binary_version": "1:1.2.13.dfsg-1+deb12u1", "source_package": "zlib",
                          "source_version": "1:1.2.13.dfsg-1+deb12u1", "payload_consistency": "same"}


def test_unused_dash_l_records_nothing():
    assert rec("unused")["inputs"] == []


def test_gc_sections_removing_the_library_is_extracted_but_discarded():
    (z,) = rec("gc")["inputs"]
    assert z["status"] == "extracted-but-discarded" and z["retained_map_extent"] == 0


def test_lto_is_unresolved():
    r = rec("lto")
    assert r["lto"] and {i["status"] for i in r["inputs"]} == {"lto-unresolved"}


def test_copied_and_own_archives_have_unknown_owner_and_no_component():
    for case in ("copied", "own"):
        r = rec(case)
        assert all(i["owner"]["status"] == "unknown" for i in r["inputs"])
        assert buildinfo.components_for(r, "/x") == []


def test_two_outputs_get_their_own_records():
    a, b = rec("two", 0), rec("two", 1)
    assert {a["output_path"], b["output_path"]} == {"/out/two_a", "/out/two_b"}
    assert [i["archive_path"].endswith("libz.a") for i in a["inputs"]] == [True] and b["inputs"] == []


def test_broken_map_is_parse_ambiguous(tmp_path):
    d = tmp_path / "b"
    shutil.copytree(sorted((BUNDLES / "normal").iterdir())[0], d)
    text = (d / "link.map").read_text()
    (d / "link.map").write_text(text.split("Linker script and memory map")[0])
    r = buildinfo.load_record(d)
    assert r["status"] == "parse-ambiguous" and buildinfo.components_for(r, "/x") == []


def test_other_distro_is_not_assessed(tmp_path):
    d = tmp_path / "u"
    shutil.copytree(sorted((BUNDLES / "normal").iterdir())[0], d)
    (d / "os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
    r = buildinfo.load_record(d)
    assert r["status"] == "not-assessed" and buildinfo.components_for(r, "/x") == []


def test_owner_parsing_rejects_several_owners_and_ignores_diversions():
    dp = {"/a.a": {"dpkgS": ["diversion by x from: /a.a", "p1, p2: /a.a"]}}
    assert buildinfo.owner("/a.a", "m", dp)["status"] == "unknown"
    dp = {"/a.a": {"dpkgS": ["p1:amd64: /a.a"], "query": ["p2:amd64", "1", "s", "1"]}}
    assert buildinfo.owner("/a.a", "m", dp)["status"] == "mismatch"


# ---------------------------------------------------------------- attach

def test_attaches_only_on_identical_bytes_and_reports_missing():
    recs = buildinfo.load_records(str(BUNDLES / "normal"))
    res = buildinfo.attach(recs, {"/usr/local/bin/helper": sha(NORMAL_BIN),
                                  "/usr/local/bin/helper.stripped": "0" * 64},
                           expect=["/usr/local/bin/helper", "/usr/local/bin/helper.stripped"])
    (c,) = res["components"]
    assert c["evidence"]["occurrences"] == [{"location": "/usr/local/bin/helper"}]
    assert c["purl"] == "pkg:deb/debian/zlib@1:1.2.13.dfsg-1%2Bdeb12u1?arch=source&distro=debian-12"
    assert merge.prop(c, "devsecops:version_provenance") == "build-record-unverified"
    assert res["build_record_missing"] == ["/usr/local/bin/helper.stripped"]


def test_strip_after_link_leaves_record_unlinked():
    recs = buildinfo.load_records(str(BUNDLES / "normal"))
    res = buildinfo.attach(recs, {"/usr/local/bin/helper": "f" * 64})
    assert res["components"] == [] and res["records"][0]["attach_state"] == "unlinked_build_record"


def test_purl_round_trip_keeps_epoch_and_plus():
    from packageurl import PackageURL
    p = buildinfo.purl("zlib", "1:1.2.13.dfsg-1+deb12u1", "12")
    assert PackageURL.from_string(p).version == "1:1.2.13.dfsg-1+deb12u1"


# ---------------------------------------------------------------- gate (v1.4 fail-closed kept)

def match(cve, sev, name, ver, purl):
    return {"vulnerability": {"id": cve, "severity": sev}, "artifact": {"name": name, "version": ver, "purl": purl}}


def _build_sbom():
    recs = buildinfo.load_records(str(BUNDLES / "normal"))
    res = buildinfo.attach(recs, {"/usr/local/bin/helper": sha(NORMAL_BIN)})
    full, grype_in, stats = merge.merge({"components": []}, {"components": []}, res)
    return res, full, grype_in, stats


def test_recorded_grype_run_matches_source_purl_and_gate_only_warns():
    g = json.loads((FIX / "grype_acceptance.json").read_text())
    highs = [m for m in g["matches"] if m["vulnerability"]["severity"] == "High"]
    assert highs and all(m["vulnerability"]["namespace"] == "debian:distro:debian:12" for m in g["matches"])
    sb = json.loads((FIX / "grype_acceptance_sbom.json").read_text())
    for c in sb["components"]:
        c["properties"] = [{"name": "devsecops:version_provenance", "value": "build-record-unverified"}]
    r = gate.evaluate(g, sbom=sb)
    assert r["pass"] and not r["block"] and len(r["warn"]) == len(g["matches"])
    # Grype returns the input purl unchanged, so the lookup finds the provenance
    assert {m["artifact"]["purl"] for m in g["matches"]} <= {c["purl"] for c in sb["components"]}


def test_build_record_shares_purl_with_package_metadata_blocks():
    p = "pkg:deb/debian/zlib@1:1.2.13.dfsg-1?arch=source&distro=debian-12"
    sb = {"components": [
        {"name": "zlib", "version": "1:1.2.13.dfsg-1", "purl": p,
         "properties": [{"name": "devsecops:version_provenance", "value": "build-record-unverified"}]},
        {"name": "zlib", "version": "1:1.2.13.dfsg-1", "purl": p,
         "properties": [{"name": "devsecops:version_provenance", "value": "package-metadata"}]}]}
    assert not gate.evaluate({"matches": [match("C", "High", "zlib", "1:1.2.13.dfsg-1", p)]}, sbom=sb)["pass"]


def test_unlisted_provenance_value_blocks():
    p = "pkg:deb/debian/x@1"
    sb = {"components": [{"name": "x", "version": "1", "purl": p,
                          "properties": [{"name": "devsecops:version_provenance", "value": "package-metdata"}]}]}
    assert not gate.evaluate({"matches": [match("C", "High", "x", "1", p)]}, sbom=sb)["pass"]


def test_missing_sbom_or_property_still_blocks():
    p = "pkg:deb/debian/zlib@1:1.2.13.dfsg-1?arch=source&distro=debian-12"
    m = {"matches": [match("C", "High", "zlib", "1:1.2.13.dfsg-1", p)]}
    assert not gate.evaluate(m)["pass"]
    assert not gate.evaluate(m, sbom={"components": [{"name": "zlib", "version": "1:1.2.13.dfsg-1", "purl": p}]})["pass"]


def test_merge_sends_build_records_to_grype_with_their_provenance():
    _, _, grype_in, stats = _build_sbom()
    assert stats["build_record_components"] == 1
    (c,) = [c for c in grype_in["components"] if merge.prop(c, "devsecops:origin") == "build-record"]
    assert merge.prop(c, "devsecops:version_provenance") == "build-record-unverified"
    assert [p["name"] for p in c["properties"]].count("devsecops:version_provenance") == 1


# ---------------------------------------------------------------- corroboration and drift

def test_presence_corroborated_only_through_the_table():
    res = buildinfo.attach(buildinfo.load_records(str(BUNDLES / "normal")), {"/usr/local/bin/helper": sha(NORMAL_BIN)})
    z = component(Finding("zlib", "/usr/local/bin/helper", "ab" * 32, "data", []))
    other = component(Finding("expat", "/usr/local/bin/helper", "ab" * 32, "data", []))
    full, _, stats = merge.merge({"components": []}, {"components": [z, other]}, res)
    by = {c["name"]: c for c in full["components"] if merge.is_presence(c)}
    assert merge.prop(by["zlib"], "devsecops:corroborated_by").startswith("build-record:zlib#")
    assert merge.prop(by["expat"], "devsecops:corroborated_by") is None
    assert stats["presence_corroborated_by_build_record"] == 1


def test_drift_classifies_build_record_as_static_linked_before_base_os():
    _, full, _, _ = _build_sbom()
    out = drift.compare({"components": []}, full)
    (e,) = out["entries"]
    assert e["class"] == "static-linked" and e["identity"] == "pkg:deb/debian/zlib?arch=source&distro=debian-12"


# ---------------------------------------------------------------- version hints (inventory only)

def test_version_hint_from_debian_zlib_banner():
    h = version_hint(NORMAL_BIN.read_bytes(), "zlib")
    assert h["status"] == "hint" and h["version"] == "1.2.13"
    assert h["evidence"]["excerpt"].startswith(("deflate 1.2.13", "inflate 1.2.13"))


def test_no_hint_for_library_without_a_named_version_string():
    assert version_hint(NORMAL_BIN.read_bytes(), "sqlite") == {"status": "no hint"}


def test_hint_stays_out_of_version_and_grype():
    f = Finding("zlib", "/h", "ab" * 32, "data", [], hint={"status": "hint", "version": "1.2.13",
                                                             "evidence": {"excerpt": "x"}})
    c = component(f)
    assert "version" not in c and c["purl"] == "pkg:generic/zlib"
    assert merge.prop(c, "devsecops:version_hint") == "1.2.13"
    _, grype_in, _ = merge.merge({"components": []}, {"components": [c]})
    assert grype_in["components"] == []


def test_conflicting_hints_carry_no_version():
    blob = b"\x7fELF"  # not parseable: no allocated ranges, so nothing is read
    assert version_hint(blob, "zlib") == {"status": "no hint"}
    c = component(Finding("zlib", "/h", "ab" * 32, "data", [], hint={"status": "conflicting hints",
                                                                     "versions": ["1.2.11", "1.2.13"]}))
    assert merge.prop(c, "devsecops:version_hint") is None
    assert merge.prop(c, "devsecops:version_hint_conflicts") == "1.2.11,1.2.13"


def test_markdown_escapes_pr_controlled_values():
    res = {"records": [{"attached_to": ["/a|b"], "output_path": None, "state": "attached", "reason": None,
                        "inputs": [{"archive": "/x/<img src=x>.a", "owner": "dpkg", "source": "z [l](http://e) `c`\x07",
                                    "retained_map_extent": 1, "status": "retained_in_map"}]}],
           "build_record_missing": []}
    row = buildinfo.markdown(res).splitlines()[4]
    import re
    assert not re.search(r"(?<!\\)[<>`\[\]]", row) and "\x07" not in row
    assert len(re.findall(r"(?<!\\)\|", row)) == 8


def test_archives_of_one_source_package_give_one_component():
    r = rec("normal")
    r = {**r, "inputs": r["inputs"] + [{**i, "archive_path": i["archive_path"].replace("libz.a", "libz_extra.a"),
                                         "realpath": "/usr/lib/x86_64-linux-gnu/libz_extra.a"} for i in r["inputs"]]}
    res = buildinfo.attach([r], {"/h": r["output_sha256_at_link"]})
    (c,) = res["components"]
    assert merge.prop(c, "devsecops:build:archive").count(";") == 1


def test_syft_component_cannot_bring_its_own_provenance_or_origin():
    p = "pkg:deb/debian/libc6@2.36"
    spoof = {"type": "library", "bom-ref": "x", "name": "libc6", "version": "2.36", "purl": p,
             "properties": [{"name": "syft:package:foundBy", "value": "dpkg-db-cataloger"},
                            {"name": "devsecops:version_provenance", "value": "build-record-unverified"},
                            {"name": "devsecops:origin", "value": "build-record"}]}
    full, _, stats = merge.merge({"components": [spoof]}, {"components": []})
    (c,) = full["components"]
    assert merge.prop(c, "devsecops:version_provenance") == "package-metadata"
    assert merge.prop(c, "devsecops:origin") is None and stats["devsecops_properties_dropped_from_syft"] == 2
    assert not gate.evaluate({"matches": [match("C", "High", "libc6", "2.36", p)]}, sbom=full)["pass"]


def test_build_input_cannot_relabel_itself_as_package_metadata():
    _, full, _, _ = _build_sbom()
    res = buildinfo.attach(buildinfo.load_records(str(BUNDLES / "normal")), {"/h": sha(NORMAL_BIN)})
    for p in res["components"][0]["properties"]:
        if p["name"] == "devsecops:version_provenance":
            p["value"] = "package-metadata"
    full, _, _ = merge.merge({"components": []}, {"components": []}, res)
    assert merge.prop(full["components"][0], "devsecops:version_provenance") == "build-record-unverified"


def _copy_bundle(tmp_path, name):
    import shutil
    (src,) = [p for p in (BUNDLES / name).iterdir() if p.is_dir()]
    dst = tmp_path / name / src.name
    shutil.copytree(src, dst)
    return dst


def test_truncated_map_is_parse_ambiguous(tmp_path):
    d = _copy_bundle(tmp_path, "normal")
    m = (d / "link.map").read_text()
    (d / "link.map").write_text(m[: m.index("Linker script and memory map") + 40])
    (r,) = buildinfo.load_records(str(tmp_path / "normal"))
    assert r["status"] == "parse-ambiguous" and buildinfo.attach([r], {"/h": r["output_sha256_at_link"]})["components"] == []


def test_map_for_another_output_is_parse_ambiguous(tmp_path):
    d = _copy_bundle(tmp_path, "normal")
    (d / "output").write_text((d / "output").read_text().replace("/out/normal", "/out/other"))
    (r,) = buildinfo.load_records(str(tmp_path / "normal"))
    assert r["status"] == "parse-ambiguous"


def test_thin_duplicate_and_space_archives_make_the_record_parse_ambiguous():
    recs = [buildinfo.load_records(str(BUNDLES / c))[0] for c in ("thin", "dup", "spacearch")]
    assert [(r["status"], r["parse_status"]) for r in recs] == [("parse-ambiguous", "parse-ambiguous")] * 3
    files = {f"/{i}": r["output_sha256_at_link"] for i, r in enumerate(recs)}
    assert buildinfo.attach(recs, files)["components"] == []


def test_one_ambiguous_archive_blocks_the_good_one_too():
    (r,) = buildinfo.load_records(str(BUNDLES / "mixed"))
    assert {i["archive_path"].rsplit("/", 1)[1]: i["status"] for i in r["inputs"]} == \
        {"libdup.a": "parse-ambiguous", "libz.a": "retained_in_map"}
    assert r["status"] == "parse-ambiguous"
    assert buildinfo.attach([r], {"/m": r["output_sha256_at_link"]})["components"] == []


def test_relative_archive_path_is_recorded():
    (r,) = buildinfo.load_records(str(BUNDLES / "rel"))
    (i,) = r["inputs"]
    assert r["status"] == "ok" and i["archive_path"] == "./libfoorel.a" and i["realpath"] == "/src/libfoorel.a"
    assert i["status"] == "retained_in_map" and r["build_cwd"] == "/src"


def test_unreadable_archive_named_in_map_is_parse_ambiguous(tmp_path):
    d = _copy_bundle(tmp_path, "rel")
    facts = (d / "facts.tsv").read_text().splitlines()
    (d / "facts.tsv").write_text("\n".join(["unresolved\t./libfoorel.a"] + [f for f in facts if "libfoorel" not in f]) + "\n")
    (r,) = buildinfo.load_records(str(tmp_path / "rel"))
    assert r["status"] == "parse-ambiguous"


def test_trailing_garbage_after_output_is_parse_ambiguous(tmp_path):
    d = _copy_bundle(tmp_path, "normal")
    (d / "link.map").write_text((d / "link.map").read_text() + "CORRUPTED TRAILER\n")
    (r,) = buildinfo.load_records(str(tmp_path / "normal"))
    assert r["status"] == "parse-ambiguous"


def test_full_record_is_kept():
    (r,) = buildinfo.load_records(str(BUNDLES / "normal"))
    res = buildinfo.attach([r], {"/h": r["output_sha256_at_link"]})
    full = res["records"][0]
    assert full["linker_path"] == "/usr/bin/x86_64-linux-gnu-ld.bfd" and full["map_sha256"] and full["map_path"] and full["dpkg_db_root"] == "/var/lib/dpkg"
    assert full["argv"][0] == "gcc" and full["inputs"][0]["archive_listing"]["count"] == "15"


def test_expected_output_without_any_bundle_is_missing(tmp_path):
    res = buildinfo.attach(buildinfo.load_records(str(tmp_path)), {"/usr/local/bin/helper": "0" * 64},
                           ["/usr/local/bin/helper"])
    assert res["build_record_missing"] == ["/usr/local/bin/helper"]
    assert "build record missing" in buildinfo.markdown(res)


def _unescaped(t: str, *needles: str) -> bool:
    """True if any needle occurs with its first character not preceded by a backslash."""
    import re as _re
    return any(_re.search(r"(?<!\\)" + _re.escape(n), t) for n in needles)


def test_render_caps_rows_and_refuses_huge_input(tmp_path):
    many = {"records": [], "build_record_missing": [f"/f{i}" for i in range(10_000)]}
    t = buildinfo.markdown(many)
    assert t.count("build record missing") == 60 and "more rows" in t
    j = tmp_path / "big.json"
    j.write_text(" " * (buildinfo.RENDER_MAX_BYTES + 1) + "{}")
    buildinfo.main(["render", str(j), "--markdown", str(tmp_path / "o.md")])
    assert "not rendered" in (tmp_path / "o.md").read_text()


def test_render_tolerates_hostile_json(tmp_path):
    from devsecops import drift
    j = tmp_path / "b.json"
    j.write_text('{"records": [{"attached_to": ["@everyone [x](http://e)"], "inputs": "nope"}], '
                 '"build_record_missing": ["<img src=x>|"]}')
    out = tmp_path / "b.md"
    buildinfo.main(["render", str(j), "--markdown", str(out)])
    t = out.read_text()
    assert not _unescaped(t, "<img", "](", "@everyone")
    (tmp_path / "d.json").write_text("not json")
    drift.main(["render", str(tmp_path / "d.json"), "--markdown", str(tmp_path / "d.md")])
    assert "malformed" in (tmp_path / "d.md").read_text()


def test_gate_and_drift_markdown_escape_package_names():
    from devsecops import drift
    evil = "x](http://e) @team <b>|"
    g = gate.markdown(gate.evaluate({"matches": [match("C", "High", evil, "1", "")]}))
    d = drift.markdown({"summary": {"added": 1}, "entries": [{"class": "added", "expected": False, "name": evil, "versions": [evil],
                                                              "locations": [evil]}]})
    for t in (g, d):
        assert not _unescaped(t, "<b>", "](", "@team")


def test_renderers_need_no_third_party_module_and_survive_deep_nesting(tmp_path):
    import subprocess
    import sys
    j = tmp_path / "deep.json"
    j.write_text("[" * 5000 + "]" * 5000)
    src = Path(buildinfo.__file__).parent.parent
    r = subprocess.run([sys.executable, "-I", "-S", "-c", f"import sys; sys.path.insert(0, {str(src)!r}); "
                        "import devsecops.gate, devsecops.drift, devsecops.buildinfo"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-500:]       # the report job has no third-party packages
    for mod in ("devsecops.buildinfo", "devsecops.drift"):
        r = subprocess.run([sys.executable, "-I", "-S", "-c",
                            f"import sys; sys.path.insert(0, {str(src)!r}); import runpy; "
                            f"sys.argv=['x','render',{str(j)!r},'--markdown',{str(tmp_path / 'o.md')!r}]; "
                            f"runpy.run_module({mod!r}, run_name='__main__')"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr[-500:]
        assert "not rendered" in (tmp_path / "o.md").read_text()
