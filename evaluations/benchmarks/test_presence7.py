"""presence7's Alpine reader and scorer, on synthetic packages."""
import base64
import gzip
import hashlib
import io
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evaluations" / "presence7"))
import alpine as A                                                         # noqa: E402
from test_openworld_read import make_elf                                   # noqa: E402


def tgz(files, end=True):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for n, d in files.items():
            i = tarfile.TarInfo(n)
            i.size = len(d)
            t.addfile(i, io.BytesIO(d))
    raw = b.getvalue()
    if not end:                                       # Alpine cuts the end-of-archive blocks of all but the last segment
        raw = raw.rstrip(b"\0")
        raw += b"\0" * (-len(raw) % 512)
    return gzip.compress(raw)


ELF = make_elf(64, True, 62, [(".rodata", 1, 2, b"\0hello world\0")])


def apk(files):
    data = tgz(files)
    control = tgz({".PKGINFO": f"pkgname = x\ndatahash = {hashlib.sha256(data).hexdigest()}\n".encode()}, end=False)
    return tgz({".SIGN.RSA.k": b"s"}, end=False) + control + data, \
        "Q1" + base64.b64encode(hashlib.sha1(control).digest()).decode()


def test_apk_elves_and_both_hashes():
    raw, c = apk({"usr/bin/x": ELF, "usr/bin/s": b"#!/bin/sh\n", "usr/share/y": ELF})
    assert [p for p, _ in A.apk_elves(raw, c)] == ["usr/bin/x"]
    with pytest.raises(ValueError, match="index"):
        A.apk_elves(raw, "Q1" + "A" * 27 + "=")
    other, _ = apk({"usr/bin/x": ELF + b"!"})
    sig, control, _ = A.members(raw, 2)
    with pytest.raises(ValueError, match="PKGINFO"):
        A.apk_elves(sig + control + A.members(other, 2)[2], c)


def test_index_signature(tmp_path):
    key, pub = tmp_path / "k", tmp_path / "k.pub"
    subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True, capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", key, "-pubout", "-out", pub], check=True, capture_output=True)
    body = tgz({"DESCRIPTION": b"d", "APKINDEX": b"C:Q1x=\nP:a\nV:1-r0\nS:10\no:src\n\nP:noorigin\nV:1\nS:1\nC:Q\n\n"})
    (tmp_path / "b").write_bytes(body)
    sig = subprocess.run(["openssl", "dgst", "-sha1", "-sign", key, tmp_path / "b"], check=True, capture_output=True).stdout
    raw = tgz({".SIGN.RSA.k.pub": sig}, end=False) + body
    (p,) = A.packages(A.verify_index(raw, pub), "main")
    assert (p["name"], p["origin"], p["size"], p["sum"]) == ("a", "src", 10, "Q1x=")
    with pytest.raises(SystemExit):
        A.verify_index(tgz({".SIGN.RSA.k.pub": sig}, end=False) + tgz({"APKINDEX": b"P:evil"}), pub)


def test_score_counts():
    def row(o, arm, top, status="not-corroborated"):
        d = {"top_a": top, "top_b": top, "abstain_b": None if top else "not-corroborated", "unconfirmed": [],
             "candidates": [[top or "z", "word", "z"]], "checks": [[top or "z", "accepted" if top else status, 0, "0"]]}
        return {"id": f"{o}|{arm}", "origin": o, "arm": arm, **{s: d for s in A.C["systems"]}}
    f = {"id": "f"}
    items = [{"origin": "a1", "stratum": "A", "truth": ["d1", "d2"], "new": f, "old": f},
             {"origin": "a2", "stratum": "A", "truth": ["d3"], "new": f, "old": None},
             {"origin": "a3", "stratum": "A", "truth": ["d4"], "new": f, "old": None}]
    items += [{"origin": f"b{i}", "stratum": "B", "truth": [], "new": f, "old": f if i == 0 else None} for i in range(4)]
    rows = [row("a1", "new", "d2"), row("a2", "new", "bad"), row("a3", "new", None), row("b0", "new", "x"),
            row("b1", "new", None), row("b2", "new", None, "download-failed"), row("b3", "new", None),
            row("a1", "old", None), row("b0", "old", None)]
    s = A.score(items, rows, {"d2", "d4"}, {"f": False})
    n = s["new"]["v5"]
    assert (n["A"]["right"], n["A"]["named"], n["A"]["accuracy"]["point"], n["A"]["precision"]["point"]) == (1, 2, 1 / 3, 0.5)
    assert n["B"]["count"] == 2 and n["B"]["names"] == [["b0", "x"], ["b2", None]] and n["failures"] == ["b2"]
    assert s["new"]["A_truth_in_pack"] == 2 and s["old"]["n"] == {"A": 1, "B": 1}
    assert s["A_new_minus_old_v5"]["diff"] == 1 and s["decision"]["names_as_components_outside_debian"] is False


def test_the_test_set_skips_the_harness_items():
    assert (A.C["harness"], A.C["test"]) == (20, 300)
