"""devsecops.openworld_presence: components, abstain records, offline opener, df file."""
import array
from fractions import Fraction

import pytest

from binsbom.openworld.corroborate import Params, Unavailable, df_key
from binsbom.openworld.debian import Sources
from devsecops import labels as L
from devsecops import openworld_presence as OP
from test_openworld_logic import SOURCES
from test_openworld_read import make_elf


def _elf(rodata: bytes) -> bytes:
    return make_elf(64, True, 183, [(".rodata", 1, 2, rodata)])


def test_scan_reports_top1_only_and_records_abstains(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "good").write_bytes(_elf(b"\0expat: bad token\0curl: also here\0plain literal one\0"
                                                 b"plain literal two\0"))
    (tmp_path / "bin" / "none").write_bytes(_elf(b"\0nothing that names a project\0"))
    lits = {"expat": {b"plain literal one", b"plain literal two"}, "curl": {b"plain literal one", b"plain literal two"}}

    def provider(src):
        if src not in lits:
            raise Unavailable("no-orig", src)
        return lits[src]

    r = OP.scan(f"dir:{tmp_path}", Sources(SOURCES), provider, {}, Params(10, 2, Fraction(1)))
    assert r["elf_files_scanned"] == 2
    (c,) = r["components"]
    props = {p["name"]: p["value"] for p in c["properties"]}
    assert c["name"] == "expat" and c["purl"] == "pkg:generic/expat" and "version" not in c
    assert props[L.P_ORIGIN] == L.ORIGIN_PRESENCE and props["devsecops:match_method"] == "open-world"
    assert props["devsecops:unconfirmed_candidates"] == "curl"
    assert props["devsecops:openworld_matched"] == "2"
    assert c["evidence"]["occurrences"] == [{"location": "/bin/good"}]
    assert r["abstained"] == [{"path": "/bin/none", "reason": "no-proposal", "proposal_only": None}]


def test_offline_opener_refuses():
    from binsbom.openworld.fetch import FetchError, download
    with pytest.raises(FetchError, match="download-failed"):
        download("https://deb.debian.org/debian/x", __import__("pathlib").Path("/nonexistent/x"),
                 opener=OP._Offline(), retries=0)


def test_df_file_matches_harness_format(tmp_path):
    keys = sorted(int.from_bytes(df_key(s), "big") for s in (b"aaaaaaaaaa", b"bbbbbbbbbb"))
    (tmp_path / "df.bin").write_bytes(array.array("Q", keys).tobytes() + array.array("I", [3, 7]).tobytes())
    t = OP.DfFile(tmp_path / "df.bin")
    assert len(t) == 2 and t.get(keys[0].to_bytes(8, "big")) == 3 and t.get(b"\0" * 8) is None


def test_scan_engine2_uses_word_tier_and_shipped_generic_table(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "w").write_bytes(_elf(b"\0built with expat parser support\0plain literal one\0"
                                              b"plain literal two\0"))
    lits = {"expat": {b"plain literal one", b"plain literal two"}}

    def provider(src):
        if src not in lits:
            raise Unavailable("no-orig", src)
        return lits[src]

    p = Params(10, 2, Fraction(1))
    assert OP.scan(f"dir:{tmp_path}", Sources(SOURCES), provider, {}, p)["components"] == []   # engine 1
    v2 = OP.Settings(p, 10, 10, "weight")
    (c,) = OP.scan(f"dir:{tmp_path}", Sources(SOURCES), provider, {}, p, v2, {})["components"]
    props = {x["name"]: x["value"] for x in c["properties"]}
    assert c["name"] == "expat" and props["devsecops:openworld_rule"] == "word"
    g = OP.load_generic(OP.GENERIC)
    assert len(g) == 2760 and g["file"] >= 10
