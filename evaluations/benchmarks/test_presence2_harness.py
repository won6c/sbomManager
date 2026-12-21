"""presence2 harness: fold, ordering, choice rule, df table, dev selection, metrics, bootstrap.
Synthetic inputs only (no Debian data)."""
import array
import importlib.util
import json
from fractions import Fraction
from pathlib import Path

import pytest

from binsbom.openworld.corroborate import Params, df_key
from binsbom.openworld.debian import Binary

_P = Path(__file__).resolve().parents[1] / "presence2" / "harness.py"
_spec = importlib.util.spec_from_file_location("presence2_harness", _P)
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)


def test_stage1_lists_existing_files_and_is_valid_json():
    c = H.cfg()
    for f in c["code_files"]:
        assert (H.ROOT / f).is_file(), f
    rec = H.stage1_record()
    assert set(rec) == {"stage1.json", *c["code_files"]}
    assert c["sample"]["dev"] + c["sample"]["test"] == c["sample"]["eligible_count"]


def test_fold_is_the_documented_hash():
    import hashlib
    for name in ("zlib", "curl", "openssl", "a", "zzz-pkg"):
        b = hashlib.sha256(("presence2-fold|" + name).encode()).digest()[0]
        assert H.fold_of(name) == ("background" if b < 0xC0 else "q3")
    names = [f"pkg{i}" for i in range(4000)]
    share = sum(H.fold_of(n) == "background" for n in names) / len(names)
    assert 0.72 < share < 0.78


def _b(pkg, src, size=10):
    return Binary(pkg, "1.0-1", src, f"pool/{pkg}.deb", "0" * 64, size)


def test_population_excludes_and_orders():
    pk = {p.package: p for p in [_b("a1", "srca"), _b("a1-dbg", "srcdbg"), _b("x-doc", "srcdoc"),
                                  *[_b(f"p{i}", f"s{i}") for i in range(200)]]}
    pop = H.population(pk, "seed")
    assert "srcdbg" not in pop and "srcdoc" not in pop
    assert all(H.fold_of(s) == "q3" for s in pop)
    assert pop == sorted(pop, key=lambda s: H.h("seed", s))


def test_pick_rule():
    per = {"bin-a": [("usr/bin/a", b"A"), ("usr/bin/b", b"B")], "bin-b": [("usr/bin/c", b"C")], "bin-c": []}
    pkg, path, data = H.pick("seed", per)
    assert pkg == min(["bin-a", "bin-b"], key=lambda p: H.h("seed", p))
    assert path == min((e[0] for e in per[pkg]), key=lambda x: H.h("seed", x))
    assert H.pick("seed", {"x": []}) is None


def test_build_df_counts_once_per_source():
    k = lambda s: int.from_bytes(df_key(s), "big")
    per_source = {"s1": {k(b"common string"), k(b"only s1 here")},
                  "s2": {k(b"common string"), k(b"two sources ok")},
                  "s3": {k(b"common string"), k(b"two sources ok")}}
    t = H.build_df(per_source)
    assert t.get(df_key(b"common string")) == 3
    assert t.get(df_key(b"two sources ok")) == 2
    assert t.get(df_key(b"only s1 here")) is None     # df 1 is not stored: weight is the same
    assert len(t) == 2


def test_df_table_roundtrip(tmp_path):
    t = H.DfTable(array.array("Q", [1, 5, 9]), array.array("I", [2, 3, 4]))
    t.save(tmp_path / "df.bin")
    u = H.DfTable.load(tmp_path / "df.bin")
    assert [u.get((x).to_bytes(8, "big")) for x in (1, 5, 9, 4)] == [2, 3, 4, None]
    assert list(u.keys()) == [x.to_bytes(8, "big") for x in (1, 5, 9)]


def test_grid_and_selection_ties():
    g = H.grid()
    assert len(g) == 45 and Params(5, 2, Fraction(1, 2)) in g
    counts = {p: 0 for p in g}
    a, b, c = Params(10, 3, Fraction(2)), Params(5, 3, Fraction(2)), Params(20, 5, Fraction(2))
    counts[a] = counts[b] = counts[c] = 7
    assert H.select(counts) == c                     # same theta: larger k wins
    counts[c] = 6
    assert H.select(counts) == b                     # same theta and k: smaller D wins
    counts[Params(20, 2, Fraction(8))] = 7
    assert H.select(counts) == Params(20, 2, Fraction(8))   # larger theta first


def test_metrics_and_bootstrap():
    rows = [(1, 1, 1, 1)] * 30 + [(0, 1, 1, 1)] * 20 + [(0, 0, 1, 0)] * 40 + [(1, 0, 1, 1)] * 10
    m = H.metrics(rows)
    assert m["accuracy_a"] == 0.4 and m["accuracy_b"] == 0.5 and m["diff"] == pytest.approx(0.1)
    assert m["precision_b"] == 50 / 60 and m["coverage_b"] == 0.6 and m["coverage_a"] == 1.0
    b1 = H.bootstrap(rows, "seed", reps=300)
    b2 = H.bootstrap(rows, "seed", reps=300)
    assert b1 == b2                                   # seeded: identical
    lo, hi = b1["ci95"]["diff"]
    assert lo < 0.1 < hi
    none = H.metrics([(0, 0, 0, 0)] * 5)
    assert none["precision_a"] is None
    assert H.bootstrap([(0, 0, 0, 0)] * 5, "s", reps=10)["skipped"]["precision_b"] == 10


def test_percentile_indices():
    m = 2000
    assert (25 * m) // 1000 == 50 and -(-975 * m // 1000) - 1 == 1949


def test_popcon_parse(tmp_path, monkeypatch):
    import gzip
    import hashlib
    text = ("#rank name inst\n1 dpkg 300 1 1 1 1 (x)\n2 apt 300 1 1 1 1 (x)\n3 zlib1g 250 1 1 1 1 (x)\n"
            "------\n4 Total 999 1 1 1 1 0\n")
    p = tmp_path / "by_inst.gz"
    p.write_bytes(gzip.compress(text.encode()))
    real = H.cfg()
    fake = json.loads(json.dumps(real))
    fake["popcon"]["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
    monkeypatch.setattr(H, "cfg", lambda: fake)
    assert H.popcon_order(p) == ["apt", "dpkg", "zlib1g"]   # inst desc, ties by name
    fake["popcon"]["sha256"] = "0" * 64
    with pytest.raises(SystemExit):
        H.popcon_order(p)
