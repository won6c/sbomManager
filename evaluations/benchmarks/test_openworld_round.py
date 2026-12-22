"""The round runner's rules that decide a number: hiding the truth, counting failures, the decision, the freeze."""
import json
import sys
from fractions import Fraction
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "evaluations"))
import openworld_round as R                                               # noqa: E402
from binsbom.openworld import core                                        # noqa: E402
from binsbom.openworld.strindex import StringIndex, key                   # noqa: E402

ROUND = ROOT / "evaluations" / "presence6" / "round.json"


class Map:
    def map_token(self, _):
        return {"lua5.3", "lua5.4", "luajit"}


def test_hiding_covers_other_versions_in_the_map_and_the_ranking():
    ix = StringIndex.build({n: (lambda v=v: {key(s) for s in v}) for n, v in
                            {"lua5.3": [b"a", b"b"], "lua5.4": [b"a"], "luajit": [b"a"]}.items()})
    h = R.Hidden(Map(), "lua5.4")
    v = R.View(ix, h)
    assert h.map_token("lua") == {"luajit"}
    assert v.rank([b"a", b"b"], 5) == ["luajit"]
    assert v.share([b"a", b"b"], "luajit") == Fraction(1, 2)              # b, held only by a hidden source, counts
    assert R.Hidden(Map()).map_token("lua") == Map().map_token("lua")


def test_round_systems():
    rd = R.Round(ROUND)
    got = {k: c for k, (c, _) in R.systems_for(rd, None).items()}
    assert got["v4"] == core.ENGINES[4] and got["v5"] == core.ENGINES[5]
    assert got["v5_noname"].name_share == 0 and got["v5_noname"].index == core.ENGINES[5].index
    e5 = core.ENGINES[5]
    assert (e5.index.theta, e5.index.margin, e5.index.top, e5.index.share, e5.name_share) == (
        8, 3, 5, Fraction(3, 10), Fraction(1, 20))


def row(top=None, why="not-corroborated", status="not-corroborated"):
    return {"top_b": top, "abstain_b": None if top else why, "checks": [["x", status, 0, "0"]]}


@pytest.mark.parametrize("r,bad", [
    (row(), False), (row(why="timeout"), True), (row(status="download-failed"), True),
    (row(status="cap-exceeded"), False), (row(top="x", status="download-failed"), False)])
def test_failures(r, bad):
    assert R.failed(r) is bad


def test_failures_count_as_named_when_the_truth_is_hidden():
    rd = R.Round(ROUND)
    rows = [row(), row("wrong"), row(why="timeout"), row(status="download-failed")]
    res = [{"id": str(i), **{s + R.ABSENT: r for s in rd.c["systems"]}} for i, r in enumerate(rows)]
    got = R.absent_score(rd, res, {str(i): f"t{i}" for i in range(4)}, "seed")["v5"]
    assert got["named"] == 3 and got["names"] == [["wrong", "t1"]] and got["failures_counted"] == ["2", "3"]


@pytest.mark.parametrize("lo,named,want", [(0.01, 60, True), (0.01, 61, False), (0.0, 10, False)])
def test_decision_needs_both(lo, named, want):
    out = {"primary_v5_minus_v4": {"ci95": [lo, 0.2]}, "truth_absent": {"v5": {"named": named, "n": 400}}}
    assert R.decision(R.Round(ROUND), out)["new_default"] is want


def test_stage1_covers_work_files_and_notices_a_change(tmp_path):
    rd = R.Round(ROUND)
    with pytest.raises(SystemExit):
        rd.stage1_record()
    rd.c = {"code_files": [], "stage1_work_files": ["index.bin"]}
    rd.dir = tmp_path
    (tmp_path / "index.bin").write_bytes(b"1")
    (tmp_path / "STAGE1_FREEZE.json").write_text(json.dumps(rd.stage1_record(tmp_path)))
    rd.check_stage1(tmp_path)
    (tmp_path / "index.bin").write_bytes(b"2")
    with pytest.raises(SystemExit, match="index.bin"):
        rd.check_stage1(tmp_path)


def test_score_waits_for_the_retry(tmp_path):
    res = [{"id": "a", "v5": row("x")}, {"id": "b", "v5": row(status="download-failed")}]
    again = tmp_path / "retry.jsonl"
    with pytest.raises(SystemExit):
        R.with_retries(res, again)
    again.write_text(json.dumps({"id": "b", "v5": row("y")}) + "\n")
    assert [r["v5"]["top_b"] for r in R.with_retries(res, again)] == ["x", "y"]
    assert R.with_retries(res[:1], tmp_path / "none") == res[:1]
