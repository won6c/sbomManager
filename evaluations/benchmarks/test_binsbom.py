"""binsbom unit tests. Builds tiny objects with the host gcc (skipped without it)."""
import shutil
import subprocess

import pytest

from binsbom import db as dbmod
from binsbom.fingerprint import patterns_from_archive, read_ar
from binsbom.identify import Identification, identify, verdicts
from binsbom.versions import in_range

needs_gcc = pytest.mark.skipif(not shutil.which("gcc") or not shutil.which("ar"),
                               reason="gcc/ar not available")

LIB = r"""
static const unsigned short table[40] = {%s};
__attribute__((noinline)) int helper_a(int x) { int s = 1; for (int i = 0; i < x; i++) s = s * 17 + (i | 0x1234); return s - 99; }
__attribute__((noinline)) int helper_b(int x) { int s = 3; for (int i = 0; i < x; i++) s = (s << 3) ^ (i * 0x777) ^ 0x4242; return s + 5; }
__attribute__((noinline)) int big(int x) { volatile int v[128]; BIG_BODY return v[x & 127]; }
int used(int x) { int s = 0; for (int i = 0; i < 40; i++) s += table[i] * (x ^ i); return s + helper_a(x) + helper_b(x) + big(x) + %d; }
int unused(int x) { int s = 7; for (int i = 0; i < x; i++) s = s * 31 + (i ^ 0x5a5a) + %d; return s; }
int third(int x) { return used(x) * 3 + unused(x & 3) - %d * x * x; }
"""
# > MIN_BIG_FUNCTION fixed bytes: one store per line with distinct constants
LIB = LIB.replace("BIG_BODY", " ".join(f"v[{i}] = x * {1000 + 7 * i} + {i * 31};" for i in range(128)))

APP = r"""
int used(int);
void _start(void) { volatile int r = used(3); (void)r;
  __asm__ volatile("mov $60, %eax; xor %edi, %edi; syscall"); }
"""


def _build(tmp_path, version: int, gc: bool):
    vdir = tmp_path / "lib" / "gcc" / f"1.{version}"
    vdir.mkdir(parents=True)
    table = ",".join(str((i * 7 + version) % 251) for i in range(40))
    (vdir / "lib.c").write_text(LIB % (table, version, version, version))
    subprocess.run(["gcc", "-O2", "-fno-pie", "-fno-stack-protector", "-ffunction-sections", "-fdata-sections",
                    "-c", str(vdir / "lib.c"), "-o", str(vdir / "lib.o")], check=True)
    subprocess.run(["ar", "rcs", str(vdir / "libx.a"), str(vdir / "lib.o")], check=True)
    (tmp_path / "app.c").write_text(APP)
    exe = tmp_path / f"app{version}{'gc' if gc else ''}"
    cmd = ["gcc", "-O2", "-fno-pie", "-no-pie", "-nostdlib", "-static", str(tmp_path / "app.c"),
           str(vdir / "libx.a"), "-o", str(exe)]
    if gc:
        cmd.insert(-2, "-Wl,--gc-sections")
    subprocess.run(cmd, check=True)
    subprocess.run(["strip", "--strip-all", str(exe)], check=True)
    return exe


def test_in_range_bounds():
    r = {"start_including": "1.2.0.6", "end_excluding": "1.2.9"}
    assert in_range("1.2.8", r) and in_range("1.2.0.6", r)
    assert not in_range("1.2.9", r) and not in_range("1.2.0", r)
    assert in_range("1.2.12", {"end_including": "1.2.12"})
    assert not in_range("1.2.13", {"end_including": "1.2.12"})


@needs_gcc
def test_ar_reader_and_patterns(tmp_path):
    _build(tmp_path, 1, gc=False)
    archive = tmp_path / "lib" / "gcc" / "1.1" / "libx.a"
    names = [n for n, _ in read_ar(archive.read_bytes())]
    assert names == ["lib.o"]
    kinds = {(p.kind, p.name) for _, p in patterns_from_archive(str(archive))}
    assert ("func", "used") in kinds and ("func", "unused") in kinds
    assert any(k == "data" for k, _ in kinds)


@needs_gcc
def test_stripped_binary_version_and_gc_absence(tmp_path):
    exe1 = _build(tmp_path, 1, gc=True)
    _build(tmp_path, 2, gc=True)
    entries = dbmod.patterns(dbmod.build(str(tmp_path / "lib"), "x"))
    [ident] = identify(str(exe1), [(p, {**e}) for p, e in entries]) or [None]
    assert ident.versions == ["1.1"]
    assert "used" in ident.matched
    assert "unused" not in ident.matched        # dropped by --gc-sections
    assert ident.can_prove_absence


@needs_gcc
def test_default_link_keeps_unused_function(tmp_path):
    exe = _build(tmp_path, 1, gc=False)
    _build(tmp_path, 2, gc=False)
    entries = dbmod.patterns(dbmod.build(str(tmp_path / "lib"), "x"))
    [ident] = identify(str(exe), entries)
    assert {"used", "unused"} <= ident.matched


CVES = {"cves": [
    {"id": "A", "ranges": [{"end_excluding": "1.3"}], "requires_all": ["deflate"]},
    {"id": "B", "ranges": [{"end_excluding": "1.3"}], "requires_all": ["inflate"]},
    {"id": "C", "ranges": [{"end_excluding": "1.3"}], "requires_all": ["zipOpen"],
     "outside_library": "minizip"},
    {"id": "D", "ranges": [{"start_including": "1.3"}], "requires_all": ["inflate"]},
]}


def test_verdicts_code_present_vs_absent():
    ident = Identification("zlib", ["1.2.11"], "fingerprint", "gcc", {"inflate"}, True,
                           {"1.2.11": {"inflate", "deflate"}})
    got = {v.cve: (v.state, v.reason) for v in verdicts(ident, CVES)}
    assert got == {"A": ("not_affected", "code_not_present"),
                   "B": ("affected", "code_present"),
                   "C": ("not_affected", "code_not_present")}   # D: version out of range


def test_absence_not_claimed_when_db_cannot_see_function():
    # deflate is unknown to the DB (e.g. inlined everywhere): absence is not evidence
    ident = Identification("zlib", ["1.2.11"], "fingerprint", "gcc", {"inflate"}, True,
                           {"1.2.11": {"inflate"}})
    got = {v.cve: v.state for v in verdicts(ident, CVES)}
    assert got["A"] == "affected_unverified"


def test_data_only_identification_never_claims_absence():
    ident = Identification("zlib", ["1.2.11"], "data")
    got = {v.cve: v.state for v in verdicts(ident, CVES)}
    assert got["A"] == got["B"] == "affected_unverified"


def test_requires_any_needs_only_one_function():
    cves = {"cves": [{"id": "E", "ranges": [{"end_excluding": "9"}],
                      "requires_any": ["der_to_raw", "raw_to_der"]}]}
    known = {"1.0": {"der_to_raw", "raw_to_der"}}
    one = Identification("m", ["1.0"], "fingerprint", "gcc", {"raw_to_der"}, True, known)
    none = Identification("m", ["1.0"], "fingerprint", "gcc", set(), True, known)
    assert [v.state for v in verdicts(one, cves)] == ["affected"]
    assert [v.state for v in verdicts(none, cves)] == ["not_affected"]


def test_version_set_straddling_range_is_uncertain():
    ident = Identification("zlib", ["1.2.13", "1.3"], "data")
    got = {v.cve: v.state for v in verdicts(ident, CVES)}
    assert got["A"] == "uncertain" and got["D"] == "uncertain"


def _pat(name, kind, byte, refs=()):
    from binsbom.fingerprint import Pattern
    return Pattern(name, bytes([byte]) * 40, b"\x01" * 40, kind, tuple(refs))


def test_absence_from_missing_table_requires_every_toolchain():
    from binsbom.identify import absent_by_tables
    t1, t2 = _pat("lext", "data", 1), _pat("lext", "data", 2)
    data = [(t1, {"library": "z", "kind": "data", "profile": "*", "profiles": ["a", "b"],
                  "versions": ["1.0"]}),
            (t2, {"library": "z", "kind": "data", "profile": "*", "profiles": ["a"],   # one toolchain only
                  "versions": ["2.0"]})]
    funcs = []
    for prof in ("a", "b"):
        for ver, t in (("1.0", t1), ("2.0", t2)):
            f = _pat("inflate_table", "func", 10 + ord(prof) + int(ver[0]), [t.digest])
            funcs.append((f, {"library": "z", "kind": "func", "profile": prof, "versions": [ver]}))
    entries = data + funcs
    assert absent_by_tables(entries, "z", ["1.0"], []) == {"inflate_table"}
    assert absent_by_tables(entries, "z", ["1.0"], [data[0]]) == set()        # table found
    assert absent_by_tables(entries, "z", ["2.0"], []) == set()               # table not stable
    assert absent_by_tables(entries, "z", ["1.0", "2.0"], []) == set()        # must hold for every candidate


def test_merge_unions_versions_and_profiles():
    e = {"library": "z", "profile": "*", "kind": "data", "code": "00", "mask": "01", "name": "t"}
    a = {"patterns": [{**e, "versions": ["1"], "profiles": ["gcc"]}]}
    b = {"patterns": [{**e, "versions": ["1", "2"], "profiles": ["clang"]}]}
    [m] = dbmod.merge(a, b)["patterns"]
    assert m["versions"] == ["1", "2"] and m["profiles"] == ["gcc", "clang"]


def test_function_not_compiled_in_matched_build_is_requires_configuration():
    cves = {"cves": [{"id": "T13", "ranges": [{"end_excluding": "9"}],
                      "requires_all": ["tls13_server_step"]}]}
    ident = Identification("m", ["3.4.1"], "fingerprint", "gcc", {"ssl_handshake"}, True,
                           {"3.4.1": {"ssl_handshake"}},
                           compiled={"3.4.1": {"ssl_handshake", "tiny_helper"}})
    [v] = verdicts(ident, cves)
    assert (v.state, v.reason) == ("not_affected", "requires_configuration")
    # defined in the build but too small to fingerprint: no claim either way
    cves["cves"][0]["requires_all"] = ["tiny_helper"]
    [v] = verdicts(ident, cves)
    assert v.state == "affected_unverified"
