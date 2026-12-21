"""open-world core: one decision flow; engine configs; the old entry points map onto it."""
from fractions import Fraction

import pytest

from binsbom.openworld import core
from binsbom.openworld.corroborate import Params
from binsbom.openworld.propose2 import Settings, decide2, to_config as cfg2
from binsbom.openworld.propose3 import Settings3, decide3, to_config as cfg3
from test_openworld_v3 import LITS, SOURCES, TARGET, lits


def test_engine_configs_are_the_measured_settings():
    assert core.ENGINES[2] == core.Config(Params(5, 5, Fraction(8)), 10, 10, ("soname", "rules", "words"), "weight")
    assert core.ENGINES[3].proposers[-1] == "loader" and core.ENGINES[3].veto is False
    with pytest.raises(ValueError):
        core.Config(Params(5, 5, Fraction(8)), proposers=("nope",))
    with pytest.raises(ValueError):
        core.Config(Params(5, 5, Fraction(8)), tie="nope")


def test_settings_map_onto_configs():
    p = Params(5, 2, Fraction(1))
    assert cfg2(Settings(p, 10, 5, "tier", True)).proposers == ("soname", "rules", "words", "path")
    c = cfg3(Settings3(Settings(p, 10, 5, "tier"), "ratio", True))
    assert (c.proposers, c.tie, c.veto, c.N) == (("soname", "rules", "words", "loader"), "ratio", True, 5)


def test_wrappers_give_core_decisions():
    p = Settings(Params(5, 2, Fraction(1)), G=10, N=10)
    for tie in ("weight", "tier", "ratio"):
        s3 = Settings3(p, tie)
        a = decide3(TARGET, None, ["R_init_geosphere"], SOURCES, lits, {}, {}, s3)
        b = core.decide(core.Facts(TARGET, None, ("R_init_geosphere",)), cfg3(s3), SOURCES, lits, {}, {})
        assert (a.top_b, a.abstain_b, [c.source for c in a.candidates]) == \
               (b.top_b, b.abstain_b, [c.source for c in b.candidates])
    d2 = decide2(TARGET, None, SOURCES, lits, {}, {}, p)
    assert all(not c.rule.startswith("loader-") for c in d2.candidates)


def test_no_strings_counts_exports_only_for_loader_engines():
    f = core.Facts({}, None, ("R_init_x",))
    assert core.decide(f, core.ENGINES[2], SOURCES, lits, {}, {}).abstain_b == "no-strings"
    assert core.decide(f, core.ENGINES[3], SOURCES, lits, {}, {}).abstain_b == "unmapped"
    assert core.identify(b"not elf", core.ENGINES[3], SOURCES, lits, {}, {}).abstain_b == "not-elf"
    assert LITS  # fixtures shared with test_openworld_v3
