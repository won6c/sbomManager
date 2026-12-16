"""dpkg and apk version ordering against orderings produced by the real tools (fixtures/versions)."""
from pathlib import Path

import pytest

from devsecops.versions import apk_compare, apk_valid, dpkg_compare, dpkg_parse, sort_key

FIX = Path(__file__).parent / "fixtures" / "versions"
SYM = {"<": -1, "=": 0, ">": 1}


def _sign(x):
    return (x > 0) - (x < 0)


@pytest.mark.parametrize("name,fn", [("dpkg_edge.txt", dpkg_compare), ("dpkg_random.txt", dpkg_compare),
                                     ("apk_edge.txt", apk_compare), ("apk_random.txt", apk_compare)])
def test_matches_the_real_tool(name, fn):
    wrong = []
    for line in (FIX / name).read_text().splitlines():
        a, b, rel = line.split()
        if _sign(fn(a, b)) != SYM[rel]:
            wrong.append(line)
    assert wrong == []


def test_dpkg_parse():
    assert dpkg_parse("1:2.38.1-5+deb12u3") == (1, "2.38.1", "5+deb12u3")
    assert dpkg_parse("1.2-3-4") == (0, "1.2-3", "4")          # revision is after the last hyphen
    assert dpkg_parse("3.0") == (0, "3.0", "")
    for bad in ("", "a1.0", "1.0 1", "x:1.0"):
        with pytest.raises(ValueError):
            dpkg_parse(bad)


def test_dpkg_policy_examples():
    assert dpkg_compare("1.0~rc1", "1.0") < 0                 # tilde sorts before the end
    assert dpkg_compare("1:0.1", "9.9") > 0                   # epoch first
    assert dpkg_compare("1.0", "1.0-0") == 0                  # absent revision == "0"
    assert dpkg_compare("1.2.13.dfsg-1", "1.2.13.dfsg-1+deb12u1") < 0


def test_apk():
    assert apk_compare("1.0_rc1", "1.0") < 0 and apk_compare("1.0_p1", "1.0") > 0
    assert apk_compare("1.2.13-r0", "1.2.13-r1") < 0
    assert not apk_valid("abc") and not apk_valid("1.0_bogus")
    with pytest.raises(ValueError):
        apk_compare("1.0_bogus", "1.0")


def test_sort_key():
    assert sorted(["1.0", "1.0~rc1", "1:0.1", "1.0+b1"], key=sort_key("deb")) == ["1.0~rc1", "1.0", "1.0+b1", "1:0.1"]
