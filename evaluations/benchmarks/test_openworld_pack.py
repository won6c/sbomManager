"""The pack gives what the literal sets give: matched strings, weight, |V|, residue; and it says what it lacks."""
import array
import base64
import hashlib
import json
import random
import sys
import tarfile
from dataclasses import replace
from fractions import Fraction

import pytest

from binsbom.openworld import core
from binsbom.openworld import pack as P
from binsbom.openworld.corroborate import Unavailable, df_key
from binsbom.openworld.debian import Sources
from binsbom.openworld.strindex import StringIndex, key
from devsecops import openworld_presence as OP
from devsecops.merge import merge
from test_openworld_read import make_elf

TEXT = "\n\n".join(f"Package: {s}\nBinary: {b}\nVersion: 1-1" for s, b in
                   (("openssl", "libssl3, libssl-dev, openssl"), ("expat", "libexpat1, expat"), ("curl", "curl"),
                    ("native", "native"), ("later", "later")))
D = core.V1_PARAMS.D


def make(tmp_path, sets, df):
    src = Sources(TEXT)
    ix = StringIndex.build({n: (lambda v=v: {key(s) for s in v}) for n, v in sets.items()}, max_sources=1 << 16)
    names = src.names()
    got = {}
    for s, lits in sets.items():
        mine = {n for n, owners in src.by_name.items() if s in owners}
        got[s] = P.count_without([x for x in lits if df.get(df_key(x), 0) <= D], s, P.tokens_of(mine))
    rows = sorted((int.from_bytes(k, "big"), n) for k, n in df.items())
    head = {"meta": {"snapshot": "T", "suite": "x"}, "D": D, "sources": names, "indexed": ix.sources,
            "status": {"native": "no-orig"}, "generic": {},
            "names": {n: sorted(names.index(s) for s in v) for n, v in src.by_name.items()},
            "counts": {s: n for s, (n, _) in got.items()}, "exceptions": {s: e for s, (_, e) in got.items() if e}}
    P.write(tmp_path / "p.bin", head, ix.keys, ix.ids, array.array("Q", [k for k, _ in rows]),
            array.array("I", [n for _, n in rows]))
    return src, P.Pack.load(tmp_path / "p.bin")


def corpus(rng):
    words = ["libssl3", "openssl", "LIBSSL-dev", "expat", "libexpat1", "curl", "error", "cannot", "read", "frame", "ssl3"]
    line = lambda: " ".join(rng.choice(words) for _ in range(rng.randint(2, 4))).encode()        # noqa: E731
    pool = list({s for s in (line() for _ in range(400)) if len(s) >= 8})
    sets = {n: set(rng.sample(pool, rng.randint(3, 120))) for n in ("openssl", "expat", "curl")}
    df = {df_key(s): rng.randint(2, 12) for s in rng.sample(pool, 60)}
    file = {s: i for i, s in enumerate(rng.sample(pool, 80))}
    file |= {b"prefix of " + s: 1000 + i for i, s in enumerate(rng.sample(pool, 30))}            # suffix matches
    return sets, df, file


@pytest.mark.parametrize("seed", range(25))
def test_pack_equals_literal_sets(tmp_path, seed):
    sets, df, file = corpus(random.Random(seed))
    src, pack = make(tmp_path, sets, df)
    f = core.Facts(file, "libssl3.so.3", ())
    cfg = replace(core.ENGINES[5], params=core.Params(D, 2, Fraction(1)))

    def lits(s):
        if s not in sets:
            raise Unavailable("no-orig" if s == "native" else "not-indexed", s)
        return sets[s]
    old = StringIndex.build({n: (lambda v=v: {key(s) for s in v}) for n, v in sets.items()})
    a = core.decide(f, cfg, src, lits, df, {}, lits, None, old)
    b = core.decide(f, cfg, pack.sources, pack.literals_for, pack.df, {}, lits, None, pack.index)
    show = lambda d: (d.top_a, d.top_b, d.unconfirmed, d.abstain_b, d.residue,                    # noqa: E731
                      [(c.candidate, c.status, c.matched, c.weight, len(c.v)) for c in d.checks])
    assert a.checks and show(a) == show(b)


def test_counts_use_neither_the_token_nor_the_source_name():
    lits = [b"libssl3 is here", b"openssl is here", b"libssl3 and OpenSSL", b"nothing named"]
    assert P.count_without(lits, "openssl", {"libssl3", "openssl"}) == (2, {"libssl3": 1})


def test_tokens_are_all_that_map():
    src = Sources(TEXT)
    toks = P.tokens_of({"openssl", "libssl3", "libssl-dev"})
    assert {"ssl3", "ssl-dev", "libopenssl"} <= toks and all("openssl" in src.map_token(t) for t in toks)


def test_pack_says_what_it_lacks(tmp_path):
    _, pack = make(tmp_path, {"expat": {b"some literal"}}, {})
    for s, why in (("native", "no-orig"), ("later", "not-indexed")):
        with pytest.raises(Unavailable) as e:
            pack.literals_for(s)
        assert e.value.reason == why
    asked = []
    OP.with_fallback(pack, lambda s: asked.append(s) or set())("later")
    with pytest.raises(Unavailable):
        OP.with_fallback(pack, asked.append)("native")
    assert asked == ["later"]
    (tmp_path / "bad.bin").write_bytes((tmp_path / "p.bin").read_bytes()[:-1])
    with pytest.raises(ValueError):
        P.Pack.load(tmp_path / "bad.bin")


def test_cli_with_a_pack_needs_nothing_else(tmp_path, monkeypatch):
    lits = {f"a rare message number {i}".encode() for i in range(30)}
    make(tmp_path, {"later": lits}, {})
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "usr" / "lib").mkdir(parents=True)
    (root / "etc" / "os-release").symlink_to("../usr/lib/os-release")
    (root / "bin" / "x").write_bytes(make_elf(64, True, 62, [(".rodata", 1, 2, b"\0" + b"\0".join(sorted(lits)) + b"\0")]))
    out = tmp_path / "o.json"

    def run(release):
        (root / "usr" / "lib" / "os-release").write_text(release)
        assert OP.main([f"dir:{root}", "-o", str(out), "--pack", str(tmp_path / "p.bin")]) == 0
        return json.loads(out.read_text())
    said = lambda r: [(c["name"], next(p["value"] for p in c["properties"] if p["name"] == OP.P_ROLE)) for c in r["components"]]   # noqa: E731,E501
    for release in ('ID="alpine"\n', "ID_LIKE=debian\nID=ubuntu\n", "", "NAME=x\nID=debian\n"):
        r = run(release)
        assert said(r) == [("later", "built-from")] and r["similar"] == [] and r["params"]["engine"] == 6
    monkeypatch.setattr("binsbom.openworld.role.BUILT_FROM_SHARE", 2)                    # now the name explains too little
    for release in ('ID="alpine"\n', "ID_LIKE=debian\nID=ubuntu\n", ""):
        r = run(release)
        assert r["components"] == [] and [(h["path"], h["similar_to"], h["role"]) for h in r["similar"]] == [
            ("/bin/x", "later", "contains")]
    r = run("NAME=x\nID=debian\n")
    assert said(r) == [("later", "contains")] and r["similar"] == []
    assert r["params"]["fallback"] == "none"
    for bad in (["--engine", "5"], ["--pack", "p", "--engine", "4"], [], ["--pack", "p", "--cache", str(tmp_path)],
                ["--pack", str(tmp_path / "p.bin"), "-D", "10"]):
        with pytest.raises(SystemExit):
            OP.main(["dir:/x", "-o", str(out), *bad])


@pytest.mark.skipif(sys.byteorder != "little", reason="format")
def test_a_go_file_is_not_silently_dropped():
    with pytest.raises(Unavailable) as e:
        OP._no_go_literals("etcd")
    assert e.value.reason == P.GO_FILE


def test_names_in_unchanged_package_files_are_set_aside(tmp_path):
    lits = {f"a rare message number {i}".encode() for i in range(30)}
    make(tmp_path, {"later": lits}, {})
    elf = make_elf(64, True, 62, [(".rodata", 1, 2, b"\0" + b"\0".join(sorted(lits)) + b"\0")])
    good, q1 = hashlib.md5(elf).hexdigest(), base64.b64encode(hashlib.sha1(elf).digest()).decode()
    root = tmp_path / "root"
    info = root / "var/lib/dpkg/info"
    for d in ("usr/lib", "usr/local", "opt", "etc", "var/lib/dpkg/info", "usr/lib/apk/db", "opt/x.dist-info"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "lib").symlink_to("usr/lib")                                   # merged /usr: the database says /lib/...
    for f in ("usr/lib/same.so", "usr/lib/replaced.so", "usr/lib/nosum.so", "usr/lib/apk.so", "usr/lib/badsum.so", "usr/local/own", "opt/wheel.so"):
        (root / f).write_bytes(elf)
    none = make_elf(64, True, 62, [(".rodata", 1, 2, b"\0nothing known here\0")])
    (root / "usr/lib/none.so").write_bytes(none)
    (root / "usr/lib/link.so").symlink_to("../local/own")                  # a packaged link does not cover its target
    (root / "etc/os-release").write_text("ID=debian\n")
    (root / "var/lib/dpkg/status").write_text("Package: p\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1-1\n")
    (info / "p.list").write_text("/lib/same.so\n/lib/replaced.so\n/lib/nosum.so\n/lib/link.so\n")
    (info / "p.md5sums").write_text(f"{good}  lib/same.so\n{'0' * 32}  lib/replaced.so\n{good}  lib/link.so\n{hashlib.md5(none).hexdigest()}  lib/none.so\n")
    (root / "usr/lib/apk/db/installed").write_text(f"P:q\nV:2-r0\nF:lib\nR:apk.so\nZ:Q1{q1}\nR:badsum.so\nZ:Q1abc\n")
    (root / "opt/x.dist-info/METADATA").write_text("Name: x\nVersion: 1\n")
    (root / "opt/x.dist-info/RECORD").write_text(
        f"wheel.so,sha256={base64.urlsafe_b64encode(hashlib.sha256(elf).digest()).decode().rstrip('=')},1\n")
    with tarfile.open(tmp_path / "root.tar", "w") as t:
        t.add(root, ".")
    for source in (f"dir:{root}", f"tar:{tmp_path / 'root.tar'}"):
        assert OP.main([source, "-o", str(tmp_path / "o.json"), "--pack", str(tmp_path / "p.bin")]) == 0
        r = json.loads((tmp_path / "o.json").read_text())
        assert r["abstained"] == [{"path": "/usr/lib/none.so", "reason": "no-proposal", "proposal_only": None, "package": "deb:p 1-1"}]
        assert [(x["path"], x["name"], x["package"], x["role"]) for x in r["packaged"]] == [
            ("/usr/lib/apk.so", "later", "apk:q 2-r0", "built-from"), ("/usr/lib/same.so", "later", "deb:p 1-1", "built-from")]
        assert {c["evidence"]["occurrences"][0]["location"] for c in r["components"]} == {
            "/usr/lib/replaced.so", "/usr/lib/nosum.so", "/usr/lib/badsum.so", "/usr/local/own", "/opt/wheel.so"}
        _, _, stats = merge({"components": []}, {"components": []}, openworld=r)
        assert (stats["openworld"]["added"], stats["openworld"]["in_unchanged_package_files"]) == (5, 2)
