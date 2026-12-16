"""Scoring and sampling functions of run_debmatch.py on synthetic data (no Docker, no network)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_debmatch as R  # noqa: E402

POOL = ["1:2.0-1", "2.0~rc1-1", "1.2+dfsg-1", "1.02-1", "2024", "1.0-1", "3.1-2", "0.9-1", "1:0.5-2", "4.0~b2"]


def test_tags():
    assert R.tags("1:2.0-1") == {"epoch"}
    assert R.tags("2.0~rc1-1") == {"tilde"}
    assert R.tags("1.2+dfsg-1+b1") == {"plus"}
    assert R.tags("1.02-1") == {"lead0"}
    assert R.tags("2024") == {"norev"}
    assert R.tags("1.0-1") == {"none"}
    assert R.tags("1:1.0~a") == {"epoch", "tilde", "norev"}
    assert R.tags("10.0-1") == {"none"}               # 0 after a digit is not a leading zero


def test_pairs_deterministic_unique_and_cover_strata():
    a = R.make_pairs(POOL, seed=1, n=60, per=2)
    assert a == R.make_pairs(POOL, seed=1, n=60, per=2)
    assert a != R.make_pairs(POOL, seed=2, n=60, per=2)
    assert len(a) == len(set(a)) == 60 and all(x != y for x, y in a)
    for s in R.strata():
        has = [v for v in POOL if s[0] in R.tags(v)], [v for v in POOL if s[1] in R.tags(v)]
        possible = any(x != y for x in has[0] for y in has[1])
        assert (sum(R.in_stratum(x, y, s) for x, y in a) >= 1) == possible or not possible


def test_pairs_stop_when_pool_is_exhausted():
    assert len(R.make_pairs(["1", "2", "3"], seed=1, n=100, per=5)) == 6


def test_ours_relation_and_q1_table():
    assert R.ours_relation("1.0~rc1", "1.0") == "<" and R.ours_relation("1:0", "9") == ">"
    assert R.ours_relation("1.0", "1.0-0") == "=" and R.ours_relation("a b", "1") == "E"
    rows = [("1", "2", "<", "<"), ("1:1", "2", ">", ">"), ("1~a", "1", "<", ">"), ("x", "y", "<", "<")]
    t = R.q1_table(rows, 3)
    assert t["sampled"]["n"] == 3 and t["sampled"]["agree"] == 2
    assert t["sampled"]["disagreements"] == [("1~a", "1", "<", ">")]
    assert t["edge"] == {"n": 1, "agree": 1, "disagreements": [], "oracle": {"<": 1}, "oracle_errors": 0}
    assert t["strata"]["tilde×norev"] == {"n": 1, "agree": 0}


def _m(name, ver, vid, src, state="fixed", ns="debian:distro:debian:12"):
    return {"vulnerability": {"id": vid, "namespace": ns, "fix": {"state": state, "versions": []}},
            "artifact": {"name": name, "version": ver, "type": "deb",
                         "purl": f"pkg:deb/debian/{name}@{ver}?distro=debian-12.15&upstream={src}"},
            "matchDetails": [{"searchedBy": {"package": {"name": src, "version": ver}}}]}


def _fixture():
    ours = {"matches": [_m("a", "1", "CVE-1", "asrc"), _m("a", "1", "CVE-2", "asrc"), _m("a", "1", "CVE-3", "asrc"),
                        _m("a", "1", "CVE-3", "asrc"),                       # duplicate row: counted once
                        _m("linux-image", "6", "CVE-K", "linux"), _m("z", "1", "CVE-Z", "z", ns="debian:distro:debian:11")],
            "temp": [_m("a", "1", "TEMP-0000000-AB", "asrc")], "undetermined": [{}, {}], "not_assessed": [],
            "kernel_headers": 4}
    grype = {"matches": [_m("a", "1", "CVE-1", "asrc"), _m("b", "1", "CVE-9", "bsrc"),
                         _m("a", "1", "CVE-N", "asrc", ns="nvd:cpe"), _m("linux-image", "6", "CVE-K", "linux")],
             "ignoredMatches": [_m("a", "1", "CVE-2", "asrc")]}
    recs = {("asrc", "CVE-1"): {"kind": "affected", "fixed": None}}
    db = {"deb": {"bookworm": {"bsrc": {"CVE-9": {"status": "undetermined", "fixed_version": None}}}}}
    return ours, grype, recs, db


def test_q2_image_registered_table():
    q = R.q2_image(*_fixture())
    assert (q["ours"], q["grype"], q["both"]) == (3, 2, 1)            # unit filter: no debian:11, no nvd:cpe, no linux
    assert (q["ours_only"], q["suppressed"], q["grype_only"], q["dup_rows"]) == (1, 1, 1, 1)
    assert q["causes"] == {"ours-only:data-coverage": 1, "grype-only:interpretation": 1}
    assert (q["linux_ours"], q["linux_grype"], q["temp"], q["undetermined"], q["kernel_headers"]) == (1, 1, 1, 2, 4)
    assert q["unexplained"] == []


def test_q2_image_sensitivity_includes_temp_and_linux():
    q = R.q2_image(*_fixture(), inclusive=True)
    assert (q["ours"], q["grype"], q["both"], q["ours_only"], q["suppressed"], q["grype_only"]) == (5, 3, 2, 2, 1, 1)


def test_ledger_rules():
    s = lambda n: {"event": "start", "attempt": n}  # noqa: E731
    e = lambda n, x: {"event": "end", "attempt": n, "exit": x}  # noqa: E731
    assert R.ledger_ok([s(1), e(1, 0)]) is None
    assert R.ledger_ok([s(1), e(1, 125), s(2), e(2, 0)]) is None
    assert R.ledger_ok([s(1), e(1, 1), s(2)]).startswith("illegal start")
    assert R.ledger_ok([s(1)]) == "an attempt never ended"


def _ledger(tmp_path, monkeypatch, preflight):
    monkeypatch.setattr(R, "RUN_ROOT", tmp_path)
    monkeypatch.setattr(R, "check_freeze", preflight)
    return R.run()


def test_failed_preflight_is_a_finished_reported_attempt(tmp_path, monkeypatch):
    def bad():
        raise SystemExit("refusing: differs")
    assert _ledger(tmp_path, monkeypatch, bad) == 1
    ev = R._attempts()
    assert [e["event"] for e in ev] == ["start", "end"] and ev[1]["exit"] == 1 and R.ledger_ok(ev) is None
    assert "preflight: refusing: differs" in (tmp_path / "attempt-1/run.log").read_text()
    monkeypatch.setattr(R, "HERE", tmp_path)          # scoring a failed attempt needs no freeze check
    R.score()
    assert "Attempt 1 failed (exit 1)" in (tmp_path / "RESULTS_debmatch.md").read_text()


def test_daemon_error_in_preflight_allows_one_retry(tmp_path, monkeypatch):
    def daemon():
        raise R.DockerDaemonError("grype db status")
    assert _ledger(tmp_path, monkeypatch, daemon) == 125
    n, _ = R.next_attempt()
    assert n == 2


def test_grype_db_status_turns_docker_125_into_daemon_error(monkeypatch):
    import subprocess
    import pytest

    class P:
        returncode, stdout, stderr = 125, "", "daemon"
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: P())
    with pytest.raises(R.DockerDaemonError):
        R.grype_db_status()


def test_manifest_failure_is_never_recorded_as_success(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "run_q1", lambda A, log: None)
    monkeypatch.setattr(R, "run_q2", lambda A, fz, log: None)

    def boom(d):
        raise OSError("disk full")
    monkeypatch.setattr(R, "raw_manifest", boom)
    monkeypatch.setattr(R, "HERE", tmp_path / "pkg")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/FREEZE_debmatch.json").write_text("{}")
    assert _ledger(tmp_path, monkeypatch, lambda: {"frozen_at_commit": "x"}) == 1
    end = R._attempts()[-1]
    assert end["exit"] == 1 and end["raw_manifest_sha256"] is None
    assert '"commit": "x"' in (tmp_path / "attempt-1/run.log").read_text()    # the measurement itself succeeded


def test_daemon_error_plus_manifest_failure_does_not_allow_retry(tmp_path, monkeypatch):
    def daemon(A, log):
        raise R.DockerDaemonError("docker save")
    monkeypatch.setattr(R, "run_q1", daemon)

    def boom(d):
        raise OSError("disk full")
    monkeypatch.setattr(R, "raw_manifest", boom)
    monkeypatch.setattr(R, "HERE", tmp_path / "pkg")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/FREEZE_debmatch.json").write_text("{}")
    assert _ledger(tmp_path, monkeypatch, lambda: {"frozen_at_commit": "x"}) == 1
    assert "docker daemon error" in (tmp_path / "attempt-1/run.log").read_text()
    import pytest
    with pytest.raises(SystemExit):
        R.next_attempt()
