"""v4 options in core: Go build path + substring corroboration, host exclusion, small-V ratio."""
from fractions import Fraction

from binsbom.openworld import core, hosts
from binsbom.openworld.corroborate import Params
from binsbom.openworld.gofile import GoBackground, buildinfo_path, go_literals, go_tokens
from test_openworld_v3 import SOURCES, lits

P = Params(5, 2, Fraction(1))


def test_go_literals_and_tokens():
    src = ('package x\n// "commented out string"\nvar a = "interpreted\\tstring\\x41"\n'
           'var b = `raw string literal`\nvar c = \'"\'\nvar d = "short"\n/* "block comment" */\n')
    assert go_literals(src) == {b"interpreted\tstringA", b"raw string literal"}
    assert go_tokens("github.com/zyedidia/micro/cmd/micro")[:2] == ["micro", "golang-github-zyedidia-micro-cmd-micro"]
    assert "golang-github-hashicorp-serf" in go_tokens("github.com/hashicorp/serf/cmd/serf")
    blob = b"\xff Go buildinf:\x08\x02" + b"\0" * 16 + b"\x08go1.19.8" + b"\x99\x01" + bytes.fromhex("3077af0c9274080241e1c107e6d618e6") \
        + b"path\tgithub.com/a/b\nbuild\t-compiler=gc\n"
    assert buildinfo_path(blob) == "github.com/a/b"


def test_go_substring_corroboration_uses_background():
    blob = b"packed:first literal xx|second literal xx|third literal xxx|common literal xx"
    f = core.Facts({}, None, (), None, (), "github.com/x/widget", blob)
    cfg = core.Config(P, 10, 10, ("go",))
    golits = lambda s: {b"first literal xx", b"second literal xx", b"third literal xxx", b"common literal xx"}
    bg = GoBackground([b"common literal xx"] * 6)
    d = core.decide(f, cfg, SOURCES, lits, {}, {}, golits, bg)
    ch = d.checks[0]
    assert ch.candidate.rule == "go-path" and b"common literal xx" not in ch.matched and len(ch.matched) == 3
    assert d.top_b == ch.candidate.source


def test_host_exclusion_table():
    assert hosts.excluded(["ADDON_Create"], []) == {"kodi"}
    assert hosts.excluded(["ngx_modules", "get_module"], ["zend_parse"]) == set()   # hosts with own modules
    assert hosts.excluded(["caml_startup_code"], []) == {"ocaml"}
    assert hosts.excluded(["R_init_DESeq2"], []) == {"rcpp", "pybind11", "cython"}
    assert "rcpp" not in hosts.excluded(["R_init_Rcpp"], [])


def test_ratio_and_exclusion_off_by_default():
    assert core.ENGINES[3].ratio is None and not core.ENGINES[3].exclude


def test_go_file_names_only_its_build_path():
    blob = b"|".join(b"dependency literal %02d" % i for i in range(10))
    f = core.Facts({b"dependency literal 00": 0}, "librcpp.so.1", (), None, (), "github.com/x/widget", blob)
    cfg = core.Config(P, 10, 10, ("soname", "go"))
    golits = lambda s: {b"dependency literal %02d" % i for i in range(10)} if s == "rcpp" else {b"other thing here"}
    d = core.decide(f, cfg, SOURCES, lits, {}, {}, golits, GoBackground([]))
    assert d.top_b is None and d.abstain_b == "go-dependency-only" and d.unconfirmed == ["rcpp"]


def test_engine4_is_presence5s_frozen_selection():
    e = core.ENGINES[4]
    assert (e.ratio, e.exclude, e.tie, e.veto) == ((2, Fraction(3, 10)), True, "weight", False)
    assert e.proposers == core.ENGINES[3].proposers + ("go",) and e.params == core.V1_PARAMS


def test_reduced_go_background_keeps_every_weight():
    import importlib.util
    from pathlib import Path
    p = Path(__file__).resolve().parents[2] / "scripts" / "build_go_background.py"
    spec = importlib.util.spec_from_file_location("build_go_background", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    blobs = [b"aa shared runtime string bb\0only in the first one", b"zz shared runtime string yy", b"third blob, all alone"]
    full, red = GoBackground(blobs), GoBackground(m.reduce_blobs(blobs))
    runs = b"\0".join(blobs).split(b"\0")
    subs = {r[i:j] for r in runs for i in range(len(r)) for j in range(i + 10, len(r) + 1)}
    assert all(max(full.df(s), 1) == max(red.df(s), 1) for s in subs)
    assert red.df(b"shared runtime string") == 2 and sum(map(len, red.blobs)) < sum(map(len, blobs))


def test_shipped_go_background_loads():
    from devsecops.openworld_presence import GO_BACKGROUND
    assert len(GoBackground.load(GO_BACKGROUND)) == 42
