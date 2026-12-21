"""presence3 harness: selection order, paired bootstrap, lineage stem."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "presence3"))
import harness3 as H3  # noqa: E402


def test_select_order():
    grid = H3.settings_grid()
    assert len(grid) == 12
    counts = {H3.skey(s): 3 for s in grid}
    best = H3.select(counts, grid)
    assert (best.N, best.tie, best.G) == (5, "weight", 50)
    counts[H3.skey(grid[-1])] = 4
    assert H3.select(counts, grid) == grid[-1]


def test_score_paired_point_and_interval():
    pairs = [(0, 1)] * 10 + [(1, 1)] * 10 + [(0, 0)] * 20
    r = H3.score_paired(pairs, "s", reps=200)
    assert r["diff"] == 0.25 and r["ci95"][0] <= 0.25 <= r["ci95"][1]
    assert H3.score_paired([(1, 1)] * 5, "s", reps=50)["ci95"] == [0.0, 0.0]


def test_stem():
    assert H3.stem("musescore2") == H3.stem("musescore3") == "musescore"
    assert H3.stem("gtk+3.0") == "gtk+"
    assert H3.stem("curl") == "curl"
