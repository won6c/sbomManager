"""The index and the worker pool only change how long the presence step takes, never what it finds."""
import multiprocessing
import os
import random
import sys

import pytest

from binsbom.fingerprint import Pattern
from binsbom.matcher import Index, _key_offset
from devsecops import presence

ZERO, PROLOGUE = bytes(12), bytes.fromhex("554157415641554154534883")


def reference(entries, blob, cap=16):
    """What the index did when its key was the first 12 bytes of the anchor, without any index."""
    out, seen = [], {}
    for i in range(len(blob)):
        for n, (pat, entry) in enumerate(entries):
            off, anchor = pat.anchor()
            if blob.startswith(anchor, i) and pat.matches_at(blob, i - off) and seen.get(n, 0) < cap:
                seen[n] = seen.get(n, 0) + 1
                out.append((pat, entry, i - off))
    return out


def pattern(name, code, wild=()):
    mask = bytes(0 if i in wild else 1 for i in range(len(code)))
    return Pattern(name, bytes(c if m else 0 for c, m in zip(code, mask)), mask), {"name": name}


@pytest.mark.parametrize("fallback", [False, True])
def test_index_finds_what_a_plain_search_finds_in_the_same_order(monkeypatch, fallback):
    if fallback:
        monkeypatch.setitem(sys.modules, "ahocorasick", None)
    rng = random.Random(7)
    noise = lambda n: bytes(rng.randrange(256) for _ in range(n))                     # noqa: E731
    codes = [ZERO + noise(20), ZERO + b"\1" + bytes(30), bytes(40), PROLOGUE + noise(4), PROLOGUE + noise(90), PROLOGUE, bytes(90) + noise(12),
             noise(12), b"ab" * 10, noise(50)]
    entries = [pattern(str(n), c) for n, c in enumerate(codes)]
    entries += [pattern("wild", PROLOGUE + bytes(4) + codes[4][16:], range(12, 16)), pattern("same", codes[3]), pattern("head", b"\7\7" + bytes(4) + codes[0], range(2, 6))]
    for _ in range(12):
        parts = [rng.choice(codes + [bytes(60), noise(9), codes[4][:30], codes[0][5:], b"\7\7" + noise(4) + codes[0], codes[9][10:]]) for _ in range(40)]
        blob = codes[6][70:] + b"".join(parts)                                        # starts inside an anchor
        want = reference(entries, blob)
        assert Index(entries).find(blob) == want and len(want) > 20
    assert len(Index(entries).find(codes[3] * 40)) == len(reference(entries, codes[3] * 40)) and Index([]).find(b"x" * 50) == []


def test_key_avoids_the_common_start():
    anchor = ZERO + bytes(range(1, 30))
    assert _key_offset(anchor) == 11 and _key_offset(ZERO) == 0 and _key_offset(bytes(200)) == 0
    assert _key_offset(bytes(300) + bytes(range(1, 50))) == 299                      # however long the zeros are


@pytest.fixture
def folder(tmp_path):
    for n in range(20):
        (tmp_path / f"f{n:02}").write_bytes(b"\x7fELF" + bytes([n]) * (30 - n))
    return f"dir:{tmp_path}"


def fake(data, entries):
    from binsbom.identify import Identification
    if data[4] == 13 and entries == ["raise"]:
        raise ValueError("bad file")
    if data[4] == 13 and entries == ["die"]:
        os._exit(9)
    return [Identification("zlib", [str(data[4])], "fingerprint")] if data[4] % 3 else []


@pytest.mark.skipif("fork" not in multiprocessing.get_all_start_methods(), reason="needs fork")
def test_workers_change_nothing_and_drop_nothing(folder, monkeypatch):
    monkeypatch.setattr(presence, "identify_bytes", fake)
    monkeypatch.setattr(presence.matcher, "_indexes", lambda entries: None)
    one = presence.scan(folder, [], 1)
    assert one == presence.scan(folder, [], 3) and [f.path for f in one["report"]] == sorted(f.path for f in one["report"])
    assert one["elf_files_scanned"] == 20 and len(one["report"]) == 13
    for jobs in (1, 3):
        with pytest.raises(ValueError, match="bad file"):
            presence.scan(folder, ["raise"], jobs)
    with pytest.raises(Exception, match="terminated abruptly"):
        presence.scan(folder, ["die"], 3)
