"""Scorer and run-rule tests for run_v15.py, on synthetic data and the development fixtures (no Docker,
no corpus)."""
import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import run_v15 as R  # noqa: E402
from devsecops import buildinfo, merge  # noqa: E402
from devsecops.presence import _patterns  # noqa: E402

FIX = Path(__file__).parents[1] / "benchmarks/fixtures/buildinfo"
ZLIB = "pkg:deb/debian/zlib@1:1.2.13.dfsg-1%2Bdeb12u1?arch=source&distro=debian-12"
EXP = json.loads((Path(__file__).parent / "m1/expected.json").read_text())


def _dev(case, as_name):
    """A development bundle, presented as if its output were /usr/local/bin/<as_name>."""
    (r,) = buildinfo.load_records(str(FIX / "bundles" / case))
    r = {**r, "output_path": "/out/" + as_name}
    return r


def _observe(case, as_name, attach=True):
    r = _dev(case, as_name)
    files = {R.CASES_DIR + as_name: r["output_sha256_at_link"] if attach else "0" * 64}
    bi = buildinfo.attach([r], files, [R.CASES_DIR + as_name])
    full, _, _ = merge.merge({"components": []}, {"components": []}, bi)
    return bi, R.m1_observed(bi, full, as_name)


@pytest.mark.parametrize("case,as_name", [("normal", "normal"), ("gc", "gc"), ("lto", "lto"), ("copied", "copied"),
                                          ("own", "own-archive"), ("rel", "relative"), ("thin", "thin"),
                                          ("dup", "dup-members"), ("mixed", "mixed"), ("spacearch", "space-path")])
def test_oracle_matches_development_fixtures(case, as_name):
    _, ob = _observe(case, as_name)
    assert R.m1_compare(EXP["cases"][as_name], ob) == []


def test_stripped_and_missing():
    bi, ob = _observe("normal", "stripped", attach=False)
    assert R.m1_compare(EXP["cases"]["stripped"], ob) == []
    assert bi["build_record_missing"] == ["/usr/local/bin/stripped"]
    no = R.m1_observed({"records": []}, {"components": []}, "no-record")
    assert R.m1_compare(EXP["cases"]["no-record"], no) == []


def test_compare_reports_each_differing_field():
    _, ob = _observe("normal", "normal")
    bad = R.m1_compare({**EXP["cases"]["normal"], "components": [], "attach_state": "x"}, ob)
    assert bad == ["attach_state", "components"]


def test_invariance():
    g = {"pass": True, "block": [], "warn": [{"id": "CVE-1", "package": "zlib", "version": "1:1"}]}
    sbom = {"components": [{"bom-ref": "b", "purl": ZLIB, "properties": [{"name": "devsecops:origin", "value": "build-record"}]}]}
    gr = {"matches": [{"vulnerability": {"id": "CVE-1"}, "artifact": {"name": "zlib", "version": "1:1", "purl": ZLIB}}]}
    inv = R.m1_invariance(g, {"pass": True, "block": [], "warn": []}, gr, sbom)
    assert inv["identical"] and inv["build_record_matches"] == 1 == inv["build_record_matches_in_warn"]
    assert inv["all_build_record_matches_warn"]
    two = R.m1_invariance(g, {"pass": True, "block": [], "warn": []},
                          {"matches": gr["matches"] * 2}, sbom)
    assert two["build_record_matches"] == 2 == two["build_record_matches_in_warn"]   # counted per match
    worse = R.m1_invariance({**g, "pass": False, "block": [{"id": "CVE-1", "package": "zlib", "version": "1:1"}], "warn": []},
                            {"pass": True, "block": [], "warn": []}, gr, sbom)
    assert not worse["identical"] and worse["build_record_matches_in_warn"] == 0


def _pc(lib, status, version=None, ev=None, conflicts=None):
    props = [{"name": "devsecops:version_hint_status", "value": status}]
    if version:
        props += [{"name": "devsecops:version_hint", "value": version},
                  {"name": "devsecops:version_hint_evidence", "value": json.dumps(ev or {})}]
    if conflicts:
        props.append({"name": "devsecops:version_hint_conflicts", "value": conflicts})
    return {"name": lib, "properties": props}


def test_m2_tables():
    libs = ["zlib", "expat"]
    rows = [{"path": "a", "target_row": True, "library": "zlib", "libraries_in_map": ["zlib"]},
            {"path": "b", "target_row": True, "library": "zlib", "libraries_in_map": ["zlib", "expat"]},
            {"path": "c", "target_row": True, "library": "expat", "libraries_in_map": ["expat"]},
            {"path": "d", "target_row": False, "library": None, "libraries_in_map": []}]
    truth = {"a": "1.2.13", "b": "1.2.11", "c": "2.4.1", "d": None}
    presence = {"a": {"components": [_pc("zlib", "hint", "1.2.13")]},
                "b": {"components": [_pc("zlib", "hint", "1.2.13"), _pc("expat", "hint", "2.0")]},
                "c": None,
                "d": {"components": [_pc("zlib", "conflicting hints", conflicts="1.2.11,1.2.13")]}}
    base = {"a": "exact", "b": "not detected", "c": "wrong"}
    T = R.m2_tables(rows, truth, presence, {"b", "c"}, base, lambda v: v, {("a", "zlib"): False}, libs)
    assert T["t2"] == {"exact": 1, "wrong": 1, "conflicting": 0, "no hint": 0, "presence miss": 1}
    assert T["t2_failed"] == ["c"]
    assert T["t4"]["n"] == 2 and T["t4"]["baseline"] == {"not detected": 1, "wrong": 1}
    assert T["t1"]["binaries_with_hint"] == (3, 4) and T["t1"]["false_hints"] == (1, 4)
    assert T["t7"]["in map, version unknown"] == 1 and T["t7"]["not in map (false)"] == 1
    assert T["t1"]["misattribution"] == {"not misattributed": 1} and T["t1"]["single_hints"] == 1
    assert T["t1"]["evidence_errors"] == [["b", "zlib"], ["b", "expat"]]
    assert T["t7"]["controls"] == {"d": {"libraries_in_map": [], "hints": [
        {"library": "zlib", "status": "conflicting hints", "version": "1.2.11,1.2.13", "in_map": False}]}}
    assert T["t8"] == (1, 2)


def test_misattribution_reextracts_the_run():
    pats = _patterns()
    data = b"\x00\x00 deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler \x00"
    off = 2
    run = R.run_at(data, off)
    ev = {"offset": off, "run_sha256": hashlib.sha256(run).hexdigest()}
    assert R.misattributed(data, ev, "zlib", pats) is False
    assert R.misattributed(data, {**ev, "run_sha256": "0" * 64}, "zlib", pats) is None
    assert R.misattributed(data, ev, "expat", pats) is True      # the zlib pattern matches: another library's


def test_attempt_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "RUN_ROOT", tmp_path)
    n, d = R.next_attempt()
    assert n == 1
    R._log_attempt({"event": "start", "attempt": 1})
    with pytest.raises(SystemExit):
        R.next_attempt()                                     # started, never ended
    R._log_attempt({"event": "end", "attempt": 1, "exit": 125})
    assert R.next_attempt()[0] == 2                          # one retry after a daemon error
    R._log_attempt({"event": "start", "attempt": 2})
    R._log_attempt({"event": "end", "attempt": 2, "exit": 1})
    with pytest.raises(SystemExit):
        R.next_attempt()


def test_failed_first_attempt_allows_no_second(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "RUN_ROOT", tmp_path)
    R._log_attempt({"event": "start", "attempt": 1})
    R._log_attempt({"event": "end", "attempt": 1, "exit": 0})
    with pytest.raises(SystemExit):
        R.next_attempt()


def test_truncate_map(tmp_path):
    import shutil
    shutil.copytree(FIX / "bundles" / "normal", tmp_path / "broken-map")
    R.truncate_map(tmp_path, "broken-map")
    (r,) = buildinfo.load_records(str(tmp_path / "broken-map"))
    assert r["status"] == "parse-ambiguous"


def test_every_control_is_listed_even_without_hints():
    rows = [{"path": "c1", "target_row": False, "library": None, "libraries_in_map": ["zlib"]},
            {"path": "c2", "target_row": False, "library": None, "libraries_in_map": []}]
    T = R.m2_tables(rows, {"c1": None, "c2": None}, {"c1": {"components": []}, "c2": {"components": []}},
                    set(), {}, lambda v: v, {}, ["zlib"])
    assert set(T["t7"]["controls"]) == {"c1", "c2"} and T["t7"]["controls"]["c1"]["libraries_in_map"] == ["zlib"]


def test_ledger_rules():
    s = lambda n: {"event": "start", "attempt": n}
    e = lambda n, x: {"event": "end", "attempt": n, "exit": x}
    assert R.ledger_ok([s(1), e(1, 0)]) is None
    assert R.ledger_ok([s(1), e(1, 125), s(2), e(2, 1)]) is None
    assert R.ledger_ok([s(1), e(1, 1), s(2), e(2, 0)])          # no retry after an ordinary failure
    assert R.ledger_ok([s(1), e(1, 125), s(2), e(2, 125), s(3), e(3, 0)])
    assert R.ledger_ok([s(1)])
    assert R.ledger_ok([s(2), e(2, 0)])


def test_scorer_refuses_files_outside_the_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "RUN_ROOT", tmp_path)
    A = tmp_path / "attempt-1"
    A.mkdir()
    (A / "a.json").write_text("{}")
    (A / "raw_manifest.json").write_text(json.dumps(R.raw_manifest(A)))
    R._log_attempt({"event": "start", "attempt": 1})
    R._log_attempt({"event": "end", "attempt": 1, "exit": 0, "raw_manifest_sha256": R.sha(A / "raw_manifest.json")})
    assert R._last_attempt()[0] == 1
    (A / "extra.json").write_text("{}")
    with pytest.raises(SystemExit):
        R._last_attempt()
    (A / "extra.json").unlink()
    (A / "a.json").write_text('{"changed": 1}')
    with pytest.raises(SystemExit):
        R._last_attempt()


def test_a_failing_gate_verdict_is_a_result_not_a_run_failure(tmp_path):
    log = open(tmp_path / "log", "w")
    r = R._run([sys.executable, "-c", "raise SystemExit(1)"], log, ok=(0, 1))
    assert r.returncode == 1
    with pytest.raises(RuntimeError):
        R._run([sys.executable, "-c", "raise SystemExit(2)"], log, ok=(0, 1))


def test_freeze_covers_every_tree():
    files = {str(p.relative_to(R.REPO)) for p in R.frozen_files()}
    for must in ("evaluations/devsecops_v15/m1/expected.json", "evaluations/devsecops_v15/m1/Dockerfile",
                 "evaluations/devsecops_v15/m1/src/zuse.c", "src/devsecops/buildinfo.py", "src/devsecops/version_strings.json",
                 "src/binsbom/identify.py", "scripts/buildinfo_wrap.sh", "ci/gate-ignores.json",
                 "evaluations/binsbom/corpus/libs/zlib/lib.sh"):
        assert must in files, must
    for p in R.REPO.joinpath("src/devsecops").rglob("*"):
        if p.is_file() and "__pycache__" not in p.parts:
            assert str(p.relative_to(R.REPO)) in files
