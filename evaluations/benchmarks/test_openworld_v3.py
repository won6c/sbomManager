"""open-world v3: loader self-names, v3 lexers, ratio/veto top-1."""
import shutil
import subprocess
from fractions import Fraction

import pytest

from binsbom.openworld.corroborate import Params, Unavailable
from binsbom.openworld.debian import Sources
from binsbom.openworld.lexer3 import cython_literals, file_literals, haskell_literals
from binsbom.openworld.propose2 import Settings
from binsbom.openworld.propose3 import Settings3, decide3, propose3
from binsbom.openworld.selfname2 import exports, loader_tokens


@pytest.mark.skipif(shutil.which("gcc") is None, reason="needs gcc")
def test_exports_from_a_real_shared_object(tmp_path):
    src = tmp_path / "m.c"
    src.write_text("void R_init_geosphere(void *d){} void *PyInit_esm(void){return 0;} void *PyInit__private(void){return 0;}\n"
                   "static void hidden(void){} void boot_Crypt__OpenSSL__X509(void){}\n")
    so = tmp_path / "m.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-o", str(so), str(src)], check=True)
    syms = exports(so.read_bytes())
    assert {"R_init_geosphere", "PyInit_esm", "boot_Crypt__OpenSSL__X509"} <= set(syms)
    assert "hidden" not in syms
    toks = [t for _k, t in loader_tokens(syms, None)]
    assert toks[:2] == ["r-cran-geosphere", "r-bioc-geosphere"]
    assert {"python-esm", "python3-esm", "esm", "libcrypt-openssl-x509-perl"} <= set(toks)
    assert not any("private" in t for t in toks)


def test_loader_tokens_ruby_python_hyphen_and_ghc():
    toks = loader_tokens(["Init_unicorn_http", "PyInit_openstep_plist"],
                         "libHSgeneric-random-1.5.0.1-22dJ9noBHNA8wgNUA3l49N-ghc9.0.2.so")
    names = [t for _k, t in toks]
    assert "python-openstep-plist" in names and "ruby-unicorn_http" in names
    assert names[-1] == "haskell-generic-random"
    assert loader_tokens([], "libfoo.so.1") == [] and exports(b"not elf") == []


def test_haskell_lexer():
    hs = ('-- "comment"\n{- {- "nested" -} -}\nmain = putStrLn "hello haskell world"\n'
          "f x' = foldl' g 'c' \"after primes literal\"\n"
          'gap = "first part \\\n      \\second part"\n')
    assert haskell_literals(hs) == {b"hello haskell world", b"after primes literal", b"first part second part"}
    assert b"Codec.Compression.BZip.Foreign" in haskell_literals("module Codec.Compression.BZip.Foreign\n  ( x ) where\n")
    assert file_literals("src/A.chs", b'module Codec.BZip.Common where\nm = "chs file literal"') == {
        b"Codec.BZip.Common", b"chs file literal"}
    assert haskell_literals('> main = print "literate only line"\nprose "not code text"\n',
                            literate=True) == {b"literate only line"}


def test_cython_lexer_and_dispatch():
    py = ('# "commented out"\nx = "plain cython literal"\ny = b\'bytes literal \' \'joined\'\n'
          'z = f"skipped {v} here"\nr = r"raw \\n kept text"\n')
    assert cython_literals(py) == {b"plain cython literal", b"bytes literal joined", b"raw \\n kept text"}
    assert file_literals("a/b.xs", b'char *s = "perl xs literal";') == {b"perl xs literal"}
    assert file_literals("a/b.go", b'x := "go literal ignored"') == set()


SOURCES = Sources("""Package: r-cran-geosphere
Binary: r-cran-geosphere

Package: rcpp
Binary: r-cran-rcpp

Package: widget
Binary: widget
""")
P = Settings(Params(5, 2, Fraction(1)), G=10, N=10)
TARGET = {b"geodesic distance computed": 0, b"bearing value out of range": 40,
          b"Rcpp exception thrown here": 80, b"rcpp internal sexp text": 120,
          b"rcpp vector index error": 160, b"rcpp eval failure noted": 200}
LITS = {"r-cran-geosphere": {b"geodesic distance computed", b"bearing value out of range"},
        "rcpp": {b"rcpp internal sexp text", b"rcpp vector index error", b"rcpp eval failure noted",
                 b"Rcpp exception thrown here", b"x" * 20, b"y" * 20, b"z" * 20, b"w" * 20}}


def lits(src):
    if src not in LITS:
        raise Unavailable("no-orig", src)
    return LITS[src]


def test_loader_candidate_ranks_first():
    cands, _r, _a = propose3(TARGET, SOURCES, None, ["R_init_geosphere"], {}, Settings3(P))
    assert cands[0].source == "r-cran-geosphere" and cands[0].rule == "loader-r"


def test_ratio_and_tier_prefer_the_program_over_the_framework():
    # rcpp is a word candidate (its literals all contain "rcpp", so only the needle-free ones count)
    LITS["rcpp"] = {b"exception object thrown", b"vector index failure", b"eval failure noted here",
                    b"a" * 9, b"b" * 9, b"c" * 9, b"d" * 9, b"e" * 9}
    target = dict(TARGET) | {b"exception object thrown": 300, b"vector index failure": 340,
                             b"eval failure noted here": 380, b"Rcpp runtime marker text": 420}
    for tie, want in (("weight", "rcpp"), ("tier", "r-cran-geosphere"), ("ratio", "r-cran-geosphere")):
        d = decide3(target, None, ["R_init_geosphere"], SOURCES, lits, {}, {}, Settings3(P, tie))
        assert d.top_b == want, tie


def test_veto_abstains_when_the_declared_name_is_rejected():
    LITS["r-cran-geosphere"] = {b"nothing in the file one", b"nothing in the file two"}
    target = dict(TARGET) | {b"exception object thrown": 300, b"vector index failure": 340,
                             b"eval failure noted here": 380, b"Rcpp runtime marker text": 420}
    d = decide3(target, None, ["R_init_geosphere"], SOURCES, lits, {}, {}, Settings3(P, "weight", veto=True))
    assert d.top_b is None and d.abstain_b == "self-name-rejected"
    d = decide3(target, None, ["R_init_geosphere"], SOURCES, lits, {}, {}, Settings3(P, "weight", veto=False))
    assert d.top_b == "rcpp"
