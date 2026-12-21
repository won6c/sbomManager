"""open-world v2: tiers, generic filter, removed strings, tie rules, path ablation; v1 untouched."""
from fractions import Fraction

from binsbom.openworld.corroborate import Params, Unavailable
from binsbom.openworld.debian import Sources
from binsbom.openworld.propose2 import Settings, decide2, propose2, vocabulary, words

SOURCES = Sources("""Package: foo
Binary: libfoo3, foo-tools

Package: widget
Binary: widget

Package: juce
Binary: juce-tools

Package: giada
Binary: giada

Package: usage
Binary: usage
""")
P = Params(5, 2, Fraction(1))


def S(**kw):
    base = dict(params=P, G=10, N=5, tie="weight", path=False)
    base.update(kw)
    return Settings(**base)


def test_words_count_strings_not_occurrences():
    w = words({b"widget widget here": 0, b"another widget line": 30})
    assert w["widget"] == (2, 0) and "here" in w and "another" in w


def test_tier_order_soname_then_rules_then_words():
    strings = {b"juce framework message text": 0, b"widget: cannot open file": 40}
    cands, removed, any_ = propose2(strings, SOURCES, "libfoo.so.3", {}, S())
    assert [(c.source, c.tier) for c in cands] == [("foo", 1), ("widget", 2), ("juce", 3)]
    assert any_ and removed == {b"widget: cannot open file"}          # v1 rule hits only


def test_generic_filter_and_N():
    strings = {b"Usage: widget [options] juce": 0}
    cands, _r, _a = propose2(strings, SOURCES, None, {"usage": 50, "widget": 3}, S(G=10))
    assert [c.source for c in cands] == ["juce", "widget"]          # usage generic; equal words: by name
    cands, _r, _a = propose2(strings, SOURCES, None, {"usage": 50, "widget": 30}, S(G=10, N=1))
    assert [c.source for c in cands] == ["juce"]


def test_path_tier_only_when_enabled():
    cands, *_ = propose2({}, SOURCES, None, {}, S(), path="usr/bin/giada")
    assert cands == []
    cands, *_ = propose2({}, SOURCES, None, {}, S(path=True), path="usr/bin/giada")
    assert [(c.source, c.rule, c.tier) for c in cands] == [("giada", "path", 4)]


def test_vocabulary_names_only():
    assert vocabulary({b"widget: error juce": 0, b"nothing mapped here": 9}, SOURCES) == {"widget", "juce"}


LITS = {
    "giada": {b"mixer channel armed", b"loop sample recorded", b"JUCE based audio host"},
    "juce": {b"audio device opened", b"midi input attached", b"buffer size changed",
             b"sample rate changed"},
}
TARGET = {b"giada: starting up": 0, b"mixer channel armed": 10, b"loop sample recorded": 40,
          b"JUCE based audio host": 55, b"audio device opened": 70, b"midi input attached": 99,
          b"buffer size changed": 130, b"sample rate changed": 160}


def lits(src):
    if src not in LITS:
        raise Unavailable("no-orig")
    return LITS[src]


def test_tie_weight_prefers_heavier_embedded_library_tier_prefers_program():
    d = decide2(TARGET, None, SOURCES, lits, {}, {}, S(tie="weight"))
    assert d.top_a == "giada" and d.top_b == "juce"
    d = decide2(TARGET, None, SOURCES, lits, {}, {}, S(tie="tier"))
    assert d.top_b == "giada" and d.unconfirmed == ["juce"]


def test_proposing_strings_never_confirm():
    # the only giada literals are the ones that named it: not corroborated
    d = decide2({b"giada: x y z w": 0}, None, SOURCES, lambda s: {b"giada: x y z w"}, {}, {}, S())
    assert d.top_b is None and d.abstain_b == "not-corroborated"


def test_abstain_reasons():
    assert decide2({}, None, SOURCES, lits, {}, {}, S()).abstain_b == "no-strings"
    assert decide2({b"plain words without names": 0}, None, SOURCES, lits, {}, {}, S()).abstain_b == "no-proposal"
    assert decide2({b"nomatch: failed here": 0}, None, SOURCES, lits, {}, {}, S()).abstain_b == "unmapped"
    assert decide2({}, "libnothing.so.1", SOURCES, lits, {}, {}, S()).abstain_b == "unmapped"
    d = decide2({b"widget: failed here": 0}, None, SOURCES, lits, {}, {}, S())
    assert d.abstain_b == "no-orig"
