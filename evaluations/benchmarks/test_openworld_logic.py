"""open-world: lexer, Debian index mapping, proposals, corroboration and the decision."""
from fractions import Fraction

import pytest

from binsbom.openworld import lexer
from binsbom.openworld.corroborate import Params, Unavailable, corroborate, decide, df_key
from binsbom.openworld.debian import Sources, checksums, packages, stanzas
from binsbom.openworld.propose import Candidate, fired, propose
from binsbom.openworld.strings import Index


# --- lexer ----------------------------------------------------------------------

def test_lexer_concatenation_escapes_and_skips():
    src = r'''
#include "not/a/literal.h"
// "commented out literal"
/* "block comment literal" */
static const char *a = "adjacent " /* c */ "pieces joined";
static const char *b = "tab\there\x41\101 ok";
static const char c = '"';  static const char *d = "after char literal";
static const wchar_t *w = L"wide literal skipped";
static const char *u = u8"utf8 literal kept";
static const char *r = R"xy(raw "quoted" \n stays)xy";
printf("%" PRIu64 " items counted here\n", n);
static const char *nul = "first piece\0second piece";
int big = 1'000'000; const char *after = "after digit separator";
static const char *spliced = "line one \
continues here";
'''
    got = lexer.literals(src)
    assert b"adjacent pieces joined" in got
    assert b"tab\thereAA ok" in got
    assert b"after char literal" in got
    assert b"utf8 literal kept" in got
    assert b'raw "quoted" \\n stays' in got
    assert b" items counted here" in got            # not joined across the macro
    assert {b"first piece", b"second piece"} <= got
    assert b"after digit separator" in got
    assert b"line one continues here" in got
    for absent in (b"not/a/literal.h", b"commented out literal", b"block comment literal",
                   b"wide literal skipped"):
        assert absent not in got


def test_lexer_unterminated_does_not_crash():
    assert lexer.literals('const char *x = "unterminated string here\nint y;') == {b"unterminated string here"}
    assert lexer.literals('R"abc(never closed') == set()


# --- Debian indexes -------------------------------------------------------------

SOURCES = """Package: zlib
Binary: zlib1g, zlib1g-dev, lib32z1
Version: 1:1.2.13.dfsg-1
Directory: pool/main/z/zlib
Checksums-Sha256:
 aa 10 zlib_1.2.13.dfsg-1.dsc
 bb 20 zlib_1.2.13.dfsg.orig.tar.xz
 cc 30 zlib_1.2.13.dfsg-1.debian.tar.xz

Package: zlib
Binary: zlib1g
Version: 1:1.2.11.dfsg-2
Checksums-Sha256:
 dd 20 zlib_1.2.11.dfsg.orig.tar.gz

Package: curl
Binary: curl, libcurl4, libcurl3-gnutls
Version: 7.88.1-10
Directory: pool/main/c/curl
Checksums-Sha256:
 ee 40 curl_7.88.1.orig.tar.gz
 ff 1 curl_7.88.1.orig.tar.gz.asc
 gg 41 curl_7.88.1.orig-extra.tar.xz

Package: base-files
Binary: base-files
Version: 12.4
Checksums-Sha256:
 hh 50 base-files_12.4.tar.xz

Package: expat
Binary: libexpat1, expat
Version: 2.5.0-1
Checksums-Sha256:
 ii 60 expat_2.5.0.orig.tar.gz
"""


def test_stanzas_and_checksums():
    st = list(stanzas(SOURCES))
    assert len(st) == 5 and st[0]["Binary"] == "zlib1g, zlib1g-dev, lib32z1"
    assert checksums(st[0]["Checksums-Sha256"])[1] == ("bb", 20, "zlib_1.2.13.dfsg.orig.tar.xz")


def test_map_token_rule_only():
    s = Sources(SOURCES)
    assert s.map_token("zlib") == {"zlib"}
    assert s.map_token("libcurl4") == {"curl"}
    assert s.map_token("CURL") == {"curl"}
    assert s.map_token("libexpat1") == {"expat"}
    assert s.map_token("expat") == {"expat"}            # Package field and Binary `expat`
    assert s.map_token("libzlib") == {"zlib"}           # lib prefix removed
    assert s.map_token("curl4") == {"curl"}             # lib prefix added: libcurl4
    assert s.map_token("nonexistent") == set()


def test_orig_highest_version_and_native():
    s = Sources(SOURCES)
    o = s.orig("zlib")
    assert o.version == "1:1.2.13.dfsg-1" and [f[2] for f in o.files] == ["zlib_1.2.13.dfsg.orig.tar.xz"]
    assert [f[2] for f in s.orig("curl").files] == ["curl_7.88.1.orig.tar.gz", "curl_7.88.1.orig-extra.tar.xz"]
    assert s.orig("base-files") is None                 # native
    assert s.orig("missing") is None


def test_packages_source_field():
    text = ("Package: zlib1g\nSource: zlib (1:1.2.13.dfsg-1)\nVersion: 1:1.2.13.dfsg-1+b1\n"
            "Filename: pool/main/z/zlib/zlib1g.deb\nSize: 9\nSHA256: AB\n\n"
            "Package: hello\nVersion: 2.10-3\nFilename: pool/main/h/hello/hello.deb\nSize: 3\nSHA256: cd\n")
    got = list(packages(text))
    assert [(b.package, b.source, b.sha256) for b in got] == [("zlib1g", "zlib", "ab"), ("hello", "hello", "cd")]


# --- proposals ------------------------------------------------------------------

def test_rules_fire():
    strings = {
        b"/build/curl-7.88.1/lib/transfer.c": 10,
        b"zlib 1.2.13 is here": 20,
        b"Copyright (C) the expat maintainers": 30,
        b"curl: option needs an argument": 40,
        b"Mozilla/5.0 compatible client": 50,
        b"nothing self describing": 60,
    }
    f = fired(strings)
    assert ("source-path", b"curl") in f[b"/build/curl-7.88.1/lib/transfer.c"]
    assert ("banner", b"zlib") in f[b"zlib 1.2.13 is here"]
    assert ("copyright", b"expat") in f[b"Copyright (C) the expat maintainers"]
    assert ("error-prefix", b"curl") in f[b"curl: option needs an argument"]
    assert ("user-agent", b"Mozilla") in f[b"Mozilla/5.0 compatible client"]
    assert b"nothing self describing" not in f


def test_propose_order_dedupe_and_top():
    s = Sources(SOURCES)
    strings = {b"expat: parse error here": 5, b"zlib 1.2.13 is here": 50,
               b"/build/curl-7.88.1/lib/transfer.c": 100, b"zlib: second mention": 1}
    cands, proposed = propose(strings, s)
    assert [c.source for c in cands] == ["curl", "zlib", "expat"]   # rule priority before offset
    assert cands[1].rule == "banner"                                  # zlib keeps its best rule
    assert proposed == set(strings)
    assert len(propose(strings, s, top=2)[0]) == 2


# --- corroboration ---------------------------------------------------------------

def _cand(src="expat", tok="expat"):
    return Candidate(src, "error-prefix", 0, tok, b"expat: x")


def test_corroborate_excludes_overlap_and_common():
    target = Index({b"unique literal one": 0, b"unique literal two": 1, b"very common string": 2,
                    b"mentions EXPAT inside": 3, b"expat: the proposal": 4})
    lits = {b"unique literal one", b"unique literal two", b"very common string",
            b"mentions EXPAT inside", b"expat: the proposal", b"not in the binary"}
    df = {df_key(b"unique literal two"): 4, df_key(b"very common string"): 50}
    ch = corroborate(_cand(), lits, target, {b"expat: the proposal"}, df, Params(10, 2, Fraction(1)))
    assert ch.matched == (b"unique literal one", b"unique literal two")
    assert ch.weight == Fraction(1) + Fraction(1, 4)
    assert ch.status == "accepted"
    assert corroborate(_cand(), lits, target, set(), df, Params(10, 3, Fraction(1))).status == "not-corroborated"
    assert corroborate(_cand(), lits, target, set(), df, Params(10, 2, Fraction(2))).status == "not-corroborated"


def test_decide_a_vs_b_and_failures():
    s = Sources(SOURCES)
    strings = {b"curl: proposal first": 0, b"expat: proposal second": 1,
               b"expat literal one": 2, b"expat literal two": 3}
    lits = {"expat": {b"expat literal one", b"expat literal two"}}

    def provider(src):
        if src == "curl":
            raise Unavailable("download-failed", "x")
        return lits.get(src, set())

    d = decide(strings, s, provider, {}, Params(10, 2, Fraction(1, 2)))
    # (a) takes the first proposal; (b) finds no support: expat's literals contain
    # its own token, so they are removed from V, and curl could not be fetched
    assert (d.top_a, d.top_b, d.abstain_b) == ("curl", None, "not-corroborated")
    assert [c.status for c in d.checks] == ["download-failed", "not-corroborated"]
    assert d.evidence == ()
    lits["expat"] |= {b"plain literal one", b"plain literal two"}
    strings |= {b"plain literal one": 4, b"plain literal two": 5}
    d = decide(strings, s, provider, {}, Params(10, 2, Fraction(1, 2)))
    assert (d.top_a, d.top_b) == ("curl", "expat")
    assert d.evidence == (b"plain literal one", b"plain literal two")


def test_decide_accepts_with_unrelated_literals_and_ties():
    s = Sources(SOURCES)
    strings = {b"curl: first proposal": 0, b"expat: second proposal": 1,
               b"shared literal one": 2, b"shared literal two": 3}
    both = {b"shared literal one", b"shared literal two"}
    d = decide(strings, s, lambda src: both, {}, Params(10, 2, Fraction(1)))
    assert d.top_b == "curl"                 # equal weight: proposal rank breaks the tie
    assert d.unconfirmed == ["expat"]
    assert d.evidence == tuple(sorted(both))
    assert 0 <= d.residue < 1


def test_decide_abstains():
    s = Sources(SOURCES)
    p = Params(10, 2, Fraction(1))
    assert decide({}, s, lambda x: set(), {}, p).abstain_b == "no-strings"
    assert decide({b"nothing to see here": 0}, s, lambda x: set(), {}, p).abstain_a == "no-proposal"
    d = decide({b"unknownproj: error here": 0}, s, lambda x: set(), {}, p)
    assert (d.abstain_a, d.abstain_b, d.residue) == ("unmapped", "unmapped", 1.0)
    d = decide({b"curl: error here": 0}, s, lambda x: set(), {}, p)
    assert (d.top_a, d.top_b, d.abstain_b) == ("curl", None, "not-corroborated")


# --- lexer and string extractor agree on a real compile -------------------------

SRC_C = r'''
#include <stdio.h>
#include <string.h>
static const char *table[] = { "alpha entry name", "beta entry name" };
int main(int argc, char **argv) {
    printf("usage line for the probe\n");
    if (argc > 3) fprintf(stderr, "too many arguments: %d\n", argc);
    if (argc > 1 && !strcmp(argv[1], "--long-option-name")) puts(table[argc & 1]);
    return 0;
}
'''


@pytest.mark.skipif(not __import__("shutil").which("gcc"), reason="gcc not available")
@pytest.mark.parametrize("opt", ["-O0", "-O2", "-Os"])
def test_lexer_literals_are_found_in_the_compiled_file(tmp_path, opt):
    import subprocess
    from binsbom.openworld import elfread
    from binsbom.openworld.strings import strings_of
    (tmp_path / "p.c").write_text(SRC_C)
    subprocess.run(["gcc", opt, "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    data = (tmp_path / "p").read_bytes()
    found = set(strings_of(data, elfread.parse(data)))
    lits = lexer.literals(SRC_C)
    assert lits == {b"alpha entry name", b"beta entry name", b"usage line for the probe",
                    b"too many arguments: %d", b"--long-option-name"}
    assert lits <= found


# --- engine: .deb walk and upstream literal provider ----------------------------

def test_engine_deb_and_upstream(tmp_path):
    import hashlib
    import io
    import tarfile
    from binsbom.openworld import engine
    from binsbom.openworld.fetch import FetchError
    from test_openworld_read import SECTIONS, _ar, _tar, make_elf

    elf = make_elf(64, True, 62, SECTIONS)
    deb = tmp_path / "x.deb"
    deb.write_bytes(_ar([("debian-binary", b"2.0\n"), ("control.tar.xz", _tar([("./control", b"x")])),
                         ("data.tar.xz", _tar([("./usr/bin/tool", elf), ("./usr/lib/debug/x", elf),
                                               ("./usr/share/x", elf), ("./usr/bin/script", b"#!/bin/sh")]))]))
    assert [p for p, _ in engine.deb_elves(deb)] == ["usr/bin/tool"]

    orig = _tar([("expat-2.5.0/lib/xmlparse.c", b'const char *m = "unrelated literal one";\n'
                                                b'const char *n = "unrelated literal two";'),
                 ("expat-2.5.0/doc/x.txt", b'"not source text"')], mode="w:gz")
    sha = hashlib.sha256(orig).hexdigest()

    class FakeArchive:
        def __init__(self):
            self.calls = []

        def pool_file(self, path, sha256):
            self.calls.append(path)
            if "curl" in path:
                raise FetchError("download-failed", path)
            p = tmp_path / f"pool{len(self.calls)}"
            p.write_bytes(orig)
            return p

    src = Sources(SOURCES.replace(" ii 60 expat_2.5.0.orig.tar.gz", f" {sha} {len(orig)} expat_2.5.0.orig.tar.gz"))
    fa = FakeArchive()
    up = engine.UpstreamLiterals(fa, src)
    assert up("expat") == {b"unrelated literal one", b"unrelated literal two"}
    assert up("expat") and len(fa.calls) == 1                  # memoised
    assert not list(tmp_path.glob("pool*"))                    # deleted after streaming
    with pytest.raises(Unavailable) as e:
        up("base-files")
    assert e.value.reason == "no-orig"
    with pytest.raises(Unavailable) as e:
        up("curl")
    assert e.value.reason == "download-failed"

    target = make_elf(32, False, 8, [(".rodata", 1, 2, b"\0expat: bad token\0unrelated literal one\0"
                                                         b"unrelated literal two\0")])
    d = engine.identify_bytes(target, src, up, {}, Params(10, 2, Fraction(1)))
    assert (d.top_a, d.top_b) == ("expat", "expat")
    assert engine.identify_bytes(b"not an elf", src, up, {}, Params(10, 2, Fraction(1))).abstain_b == "not-elf"


def test_upstream_disk_cache(tmp_path):
    import hashlib
    from binsbom.openworld import engine
    from binsbom.openworld.fetch import FetchError
    from test_openworld_read import _tar

    orig = _tar([("expat-2.5.0/lib/a.c", b'const char *m = "cached literal one";')], mode="w:gz")
    sha = hashlib.sha256(orig).hexdigest()
    src = Sources(SOURCES.replace(" ii 60 expat_2.5.0.orig.tar.gz", f" {sha} {len(orig)} expat_2.5.0.orig.tar.gz"))
    calls = []

    class FA:
        def pool_file(self, path, sha256):
            calls.append(path)
            if "curl" in path:
                raise FetchError("download-failed", path)
            p = tmp_path / f"pool{len(calls)}"
            p.write_bytes(orig)
            return p

    cache = tmp_path / "lits"
    for _ in range(2):                                  # second instance reads the disk cache
        up = engine.UpstreamLiterals(FA(), src, cache_dir=cache, keep_in_memory=1)
        assert up("expat") == {b"cached literal one"}
        with pytest.raises(Unavailable):
            up("base-files")
        with pytest.raises(Unavailable):
            up("curl")
        assert up("expat") == {b"cached literal one"}   # evicted from memory, back from disk
    assert calls.count("pool/main/c/curl/curl_7.88.1.orig.tar.gz") == 2   # transient failure not cached
    assert sum("expat" in c for c in calls) == 1
    assert sorted(p.name for p in cache.iterdir()) == ["base-files.lits", "expat.lits"]


def test_cache_keeps_literal_starting_with_bang(tmp_path):
    """Audit finding: a literal set whose smallest member starts with '!' was read back as a failure."""
    import hashlib
    from binsbom.openworld import engine
    from test_openworld_read import _tar
    orig = _tar([("expat-2.5.0/lib/a.c", b'const char *a = "!abcdefghij"; const char *b = "hello world test";')],
                mode="w:gz")
    sha = hashlib.sha256(orig).hexdigest()
    src = Sources(SOURCES.replace(" ii 60 expat_2.5.0.orig.tar.gz", f" {sha} {len(orig)} expat_2.5.0.orig.tar.gz"))

    class FA:
        def pool_file(self, path, sha256):
            p = tmp_path / "pool"
            p.write_bytes(orig)
            return p

    for _ in range(2):
        up = engine.UpstreamLiterals(FA(), src, cache_dir=tmp_path / "lits")
        assert up("expat") == {b"!abcdefghij", b"hello world test"}
