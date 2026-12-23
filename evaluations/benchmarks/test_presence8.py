"""Engine 6's role and presence8's scorer, on synthetic data."""
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evaluations" / "presence8"))
import round8 as E                                                         # noqa: E402
from binsbom.openworld import core                                         # noqa: E402
from binsbom.openworld.corroborate import Decision                         # noqa: E402
from binsbom.openworld.role import role                                    # noqa: E402


class Shares:
    def __init__(self, x):
        self.x = x

    def share(self, strings, source):
        return self.x


def test_role():
    f, named, none = core.Facts({}, None, ()), Decision([], "x", "x"), Decision([], None, None)
    assert role(f, named, Shares(Fraction(1, 5))) == ("built-from", Fraction(1, 5))
    assert role(f, named, Shares(Fraction(199, 1000)))[0] == "contains"
    assert role(f, none, Shares(Fraction(1))) == (None, None)
    assert role(core.Facts({}, None, (), blob=b"go"), named, None) == ("built-from", None)


def test_score():
    items = [{"origin": f"a{i}", "stratum": "A", "truth": ["d"], "new": {}} for i in range(3)]
    items += [{"origin": f"b{i}", "stratum": "B", "truth": [], "new": {}} for i in range(4)]
    r = lambda k, name, said=None, unfetched=(): {"key": k, "name": name, "role": said, "unfetched": list(unfetched)}           # noqa: E731,E501
    rows = [r("a0", "d", "built-from"), r("a1", "d", "contains"), r("a2", "x", "built-from"),
            r("b0", "x", "built-from", ["y"]), r("b1", "x", "contains"), r("b2", None, None, ["y"]), r("b3", None)]
    s = E.score(items, rows)
    a = s["A"]
    assert (a["built-from"]["right"], a["built-from"]["named"], a["contains"]["right"], a["any"]["named"]) == (1, 2, 1, 3)
    assert a["weakened"] == ["a1"] and a["built-from"]["names_wrong"] == [["a2", "x", ["d"]]]
    assert [s["B"][k]["count"] for k in ("built-from", "contains", "any")] == [2, 1, 3]
    assert s["decision"] == {"precision_ok": False, "false_names_ok": False, "built_from_is_component_outside_debian": False}


def test_unfetched_rows_are_tried_again_and_a_run_resumes(tmp_path, monkeypatch):
    (tmp_path / "f").write_bytes(b"x")
    calls = []

    def fake(pv, data):
        calls.append(pv)
        return {"unfetched": ["y"] if len(calls) == 1 else [], "name": None}
    monkeypatch.setattr(E, "engine6", fake)
    out, n = tmp_path / "run.jsonl", iter(range(9))
    E.run_rows(lambda: next(n), [("a", tmp_path / "f")], out)
    E.run_rows(lambda: next(n), [("a", tmp_path / "f"), ("b", tmp_path / "f")], out)
    rows = [E.json.loads(line) for line in out.read_text().splitlines()]
    assert calls == [0, 1, 2] and [x["key"] for x in rows] == ["a", "b"] and rows[0]["tries"] == 2
