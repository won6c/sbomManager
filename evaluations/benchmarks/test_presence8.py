"""Engine 6's contents step and presence8's builder and scorer, on synthetic data."""
import shutil
import sys
from fractions import Fraction
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evaluations" / "presence8"))
import round8 as E                                                         # noqa: E402
from binsbom.openworld import contained as K, core                         # noqa: E402
from binsbom.openworld.corroborate import Decision                         # noqa: E402

P = core.V1_PARAMS


class Table:
    def __init__(self, held):
        self.held = {n: set(v) for n, v in held.items()}

    def all_holders(self, s):
        return tuple(n for n, v in sorted(self.held.items()) if s in v)

    def rank(self, strings, top):
        score = {}
        for s in strings:
            for h in self.all_holders(s):
                score[h] = score.get(h, 0) + Fraction(1, len(self.all_holders(s)))
        return sorted(score, key=lambda h: (-score[h], h))[:top]

    def share(self, strings, source):
        return Fraction(sum(source in self.all_holders(s) for s in strings), max(len(strings), 1))


def S(tag, n):
    return [f"{tag} message {i:03d}".encode() for i in range(n)]


def run(strings, table, top=None, margin="2", blob=b""):
    f = core.Facts({s: i for i, s in enumerate(strings)}, None, (), blob=blob)
    return K.contents(f, Decision([], top, top), Table(table), {}, P, K.Rule(Fraction(margin)))


def test_role_and_list():
    t = {"prog": S("aa", 30), "liba": S("bb", 20), "libb": S("cc", 10), "few": S("dd", 7)}
    c = run(S("aa", 30) + S("bb", 20) + S("cc", 10) + S("dd", 7), t, "prog")
    assert c.role == "built-from" and [x.source for x in c.contains] == ["liba", "libb"]       # 7 strings weigh 7 < 8
    c = run(S("aa", 5) + S("zz", 95), t, "prog")
    assert (c.role, c.contains) == ("contains", [])
    assert run(S("aa", 20) + S("zz", 80), t, "prog").role == "built-from"                          # exactly 1/5


def test_a_copy_makes_the_group_ambiguous_and_its_strings_are_gone():
    t = {"lib": S("bb", 20), "bundler": S("bb", 11) + S("cc", 40), "other": S("ee", 9)}
    c = run(S("bb", 20) + S("ee", 9), t)
    assert c.ambiguous == [["lib", "bundler"]] and [x.source for x in c.contains] == ["other"]
    assert [x.source for x in run(S("bb", 20), t, margin="3/2").contains] == ["lib"]
    assert c.role is None


def test_own_name_and_background_do_not_count():
    f = core.Facts({s: 0 for s in S("mylib", 20)}, None, ())
    assert K.contents(f, Decision([], None, None), Table({"mylib": S("mylib", 20)}), {}, P, K.Rule(Fraction(2))).contains == []
    from binsbom.openworld.corroborate import df_key
    df = {df_key(s): 6 for s in S("bb", 20)}
    f = core.Facts({s: 0 for s in S("bb", 20)}, None, ())
    assert K.contents(f, Decision([], None, None), Table({"lib": S("bb", 20)}), df, P, K.Rule(Fraction(2))).contains == []


def test_limit_and_go():
    t = {f"lib{i:02d}": S(f"x{i:02d}", 9) for i in range(12)}
    c = run([s for v in t.values() for s in v], t)
    assert len(c.contains) == 10 and c.limit_reached
    c = run(S("x00", 9), t, "lib00", blob=b"go")
    assert (c.role, c.share, c.contains) == ("built-from", None, [])


def test_ar_reader():
    head = lambda n, d: n.ljust(16).encode() + b"0".ljust(12) + b"0".ljust(6) * 2 + b"644".ljust(8) + str(len(d)).ljust(10).encode() + b"`\n"      # noqa: E731,E501
    names = b"a_long_member_name.o/\n"
    raw = b"!<arch>\n"
    for n, d in (("/", b"xx"), ("//", names), ("/0", b"abc"), ("b.o/", b"de")):
        raw += head(n, d) + d + b"\n" * (len(d) % 2)
    assert list(E.ar_members(raw)) == [("a_long_member_name.o", b"abc"), ("b.o", b"de")]
    with pytest.raises(ValueError):
        list(E.ar_members(b"nope"))


@pytest.mark.skipif(not shutil.which("gcc") or not shutil.which("ld"), reason="needs gcc and ld")
def test_link_keeps_every_object_and_leaves_symbols_unresolved(tmp_path):
    import subprocess
    objs = []
    for i in range(2):
        (tmp_path / "x.c").write_text(f'extern void gone(const char *);\nvoid same(void) {{ gone("only in object {i}"); }}\n')
        subprocess.run(["gcc", "-c", "-O1", "x.c", "-o", "x.o"], cwd=tmp_path, check=True)
        objs.append((tmp_path / "x.o").read_bytes())
    assert all(map(E.is_object, objs))
    out = E.link(objs)
    assert {b"only in object 0", b"only in object 1"} <= E.file_strings(out) and not E.is_object(out)


def test_built_score_and_choice():
    part = lambda o, t, n=9: {"origin": o, "truth": t, "strings": n, "objects": 1}                      # noqa: E731
    items = [{"id": "1", "parts": [part("z", ["zlib"]), part("own", [])]},
             {"id": "2", "parts": [part("z", ["zlib"]), part("p", ["png"], 3), part("q", ["qq"], 0)]}]
    r = lambda k, top, names, amb=(): {"key": k, "v5": top, "2": {"contains": [[n, 9, "9"] for n in names],                         # noqa: E731,E501
                                                                  "ambiguous": list(amb), "limit_reached": False}}
    rows = [r("1", None, ["zlib", "bad"]), r("2", "png", [], [["zlib", "x"]])]
    s = E.built_score(items, rows, "2")
    c = s["contained_list"]
    assert (c["precision"]["hits"], c["precision"]["n"], c["recall"]["hits"], c["recall"]["n"]) == (1, 2, 1, 3)
    assert c["recall_5_strings"]["n"] == 2 and c["wrong"] == [["bad", ["z", "own"]]]
    assert s["engine6_all"]["recall"]["hits"] == 2 and s["ambiguous"] == {"groups": 1, "with_a_right_one": 1}
    mk = lambda h, n, rec: {"contained_list": {"precision": {"hits": h, "n": n}, "recall": {"hits": rec}}}                  # noqa: E731,E501
    assert E.choose({"3/2": mk(80, 100, 80), "2": mk(9, 10, 9), "3": mk(9, 10, 9)}) == "3"
    assert E.choose({"2": mk(1, 10, 1)}) is None


def test_role_score():
    items = [{"origin": f"a{i}", "stratum": "A", "truth": ["d"], "new": {}} for i in range(3)]
    items += [{"origin": f"b{i}", "stratum": "B", "truth": [], "new": {}} for i in range(4)]
    m = E.C["margins"][0]
    r = lambda k, top, role=None, failed=False, names=(): {"key": k, "v5": top, "failed": failed,                       # noqa: E731,E501
                                                           m: {"role": role, "contains": [[n, 9, "9"] for n in names]}}
    rows = [r("a0", "d", "built-from"), r("a1", "d", "contains"), r("a2", "x", "built-from"),
            r("b0", "x", "built-from"), r("b1", "x", "contains"), r("b2", None, failed=True), r("b3", None, names=["z"])]
    s = E.role_score(items, rows, m)
    assert (s["A"]["built-from"]["right"], s["A"]["built-from"]["named"], s["A"]["contains"]["right"], s["A"]["any"]["named"]) == (1, 2, 1, 3)
    assert [s["B"][k]["count"] for k in ("built-from", "contains", "any", "any_or_listed")] == [2, 1, 3, 4]
    assert s["decision"]["built_from_is_component_outside_debian"] is False
