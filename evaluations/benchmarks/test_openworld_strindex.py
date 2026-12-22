"""String index: build/save/load, ranking by rarity, and the stricter acceptance of what it proposes."""
from dataclasses import replace
from fractions import Fraction

import pytest

from binsbom.openworld import core
from binsbom.openworld.strindex import StringIndex, key


def index_of(sets, **kw):
    return StringIndex.build({n: (lambda v=v: {key(s) for s in v}) for n, v in sets.items()}, **kw)


class NoNames:
    """A package map that recognises no name: only the index can propose."""
    def map_token(self, _):
        return set()


def rare(tag, n):
    return [f"{tag} message number {i} went wrong".encode() for i in range(n)]


SETS = {"alpha": rare("one", 30), "beta": rare("two", 30) + rare("one", 5), "gamma": [b"shared by all of them"]}


def test_round_trip_and_holders(tmp_path):
    ix = index_of(SETS)
    ix.save(tmp_path / "i.bin", snapshot="x")
    got = StringIndex.load(tmp_path / "i.bin")
    assert got.holders(b"one message number 0 went wrong") == ["alpha", "beta"]
    assert got.holders(b"one message number 9 went wrong") == ["alpha"]
    assert got.holders(b"unknown") == []
    (tmp_path / "bad").write_bytes((tmp_path / "i.bin").read_bytes()[:-1])
    with pytest.raises(ValueError):
        StringIndex.load(tmp_path / "bad")


def test_strings_in_too_many_sources_are_dropped():
    ix = index_of({f"s{i}": [b"common", b"own %d" % i] for i in range(4)}, max_sources=3)
    assert ix.holders(b"common") == [] and ix.holders(b"own 2") == ["s2"]


def test_rank_prefers_rare_strings_and_can_hide_a_source():
    ix = index_of(SETS)
    assert ix.rank(SETS["alpha"], 5) == ["alpha", "beta"]
    assert ix.rank(SETS["alpha"], 5, absent=lambda s: s == "alpha") == ["beta"]


def decide(strings, sets, theta=8, margin=2, index=True):
    f = core.Facts({s: 0 for s in strings}, None, ())
    cfg = replace(core.ENGINES[4], index=core.IndexRule(Fraction(theta), Fraction(margin)) if index else None)
    return core.decide(f, cfg, NoNames(), lambda s: set(sets[s]), {}, {}, lambda s: set(), None,
                       index_of(sets) if index else None)


def test_index_names_a_file_that_never_names_itself():
    assert decide(SETS["alpha"], SETS, index=False).top_b is None
    d = decide(SETS["alpha"], SETS)
    assert d.top_b == "alpha" and d.checks[0].candidate.rule == "index"


def test_index_candidate_needs_weight_and_margin():
    assert decide(SETS["alpha"], SETS, theta=31).top_b is None
    fork = {**SETS, "alpha-fork": SETS["alpha"][:20]}
    assert decide(SETS["alpha"], fork, margin=2).top_b is None          # 30 against 20
    assert decide(SETS["alpha"], fork, margin=1).top_b == "alpha"


def test_a_config_with_a_rule_needs_the_index():
    f = core.Facts({b"x": 0}, None, ())
    cfg = replace(core.ENGINES[4], index=core.IndexRule(Fraction(8), Fraction(2)))
    with pytest.raises(ValueError):
        core.decide(f, cfg, NoNames(), None, {}, {}, None, None)


def test_share_keeps_strings_nobody_holds_and_drops_common_ones(tmp_path):
    ix = index_of({f"s{i}": [b"common", b"own %d" % i] for i in range(4)}, max_sources=3)
    ix.save(tmp_path / "i.bin")
    ix = StringIndex.load(tmp_path / "i.bin")
    assert ix.is_common(b"common") and not ix.is_common(b"own 1") and not ix.is_common(b"nobody")
    assert ix.share([b"common", b"own 1", b"nobody"], "s1") == Fraction(1, 2)
    assert ix.share([b"common"], "s1") == 0


def test_a_relative_that_explains_little_of_the_file_is_not_named():
    """20 of the file's 60 strings are the relative's; the other 40 are in no indexed source."""
    strings = rare("copied", 20) + rare("unknown", 40)
    sets = {"relative": rare("copied", 20)}
    f = core.Facts({s: 0 for s in strings}, None, ())
    for share, want in ((0, "relative"), (Fraction(1, 3), "relative"), (Fraction(2, 5), None)):
        cfg = replace(core.ENGINES[4], index=core.IndexRule(Fraction(8), Fraction(2), share=Fraction(share)))
        d = core.decide(f, cfg, NoNames(), lambda s: set(sets[s]), {}, {}, lambda s: set(), None, index_of(sets))
        assert d.top_b == want


def test_a_merely_mentioned_source_must_explain_part_of_the_file():
    """The file names `alpha` and holds 10 of its strings; 40 others are nobody's."""
    class Names:
        def map_token(self, t):
            return {"alpha"} if t == "alpha" else set()
    strings = [b"alpha: usage and options"] + rare("one", 10) + rare("unknown", 40)
    f = core.Facts({s: 0 for s in strings}, None, ())
    e4 = core.ENGINES[4]
    run = lambda cfg: core.decide(f, cfg, Names(), lambda s: set(SETS[s]), {}, {}, lambda s: set(), None,  # noqa: E731
                                  index_of(SETS))
    d = run(e4)
    assert d.top_b == "alpha" and d.checks[0].candidate.rule in core.STRING_RULES
    on = replace(e4, index=core.IndexRule(Fraction(8), Fraction(3), share=Fraction(3, 10)))
    assert run(replace(on, name_share=Fraction(1, 10))).top_b == "alpha"            # share 10/51
    assert run(replace(on, name_share=Fraction(1, 5))).top_b is None
    with pytest.raises(ValueError):
        replace(e4, name_share=Fraction(1, 10))
