"""Which Debian sources contain a string: an index from upstream literals to source packages.

The proposers in propose*.py need a file to name its package. This one does not: it looks the file's own
strings up and ranks sources by rarity, score = sum of 1 / (sources holding the string), over strings held by at
most MAX_SOURCES sources (BAT's idea, Hemel et al., MSR 2011). It only proposes; `core.decide` still
corroborates, under a stricter rule, because the same strings that ranked a source also confirm it.

`share` is how much of a file one source explains. Strings held by more than MAX_SOURCES sources say nothing
and are left out of it; strings nobody holds stay in, since they suggest that the true source is not indexed.

File: MAGIC, a JSON line, sorted 8-byte string keys, one 2-byte source number per key (a string held
by n sources has n entries), then the sorted keys of the strings held by too many sources.
"""
from __future__ import annotations

import hashlib
import json
from array import array
from bisect import bisect_left
from collections.abc import Callable, Iterable
from fractions import Fraction
from pathlib import Path

MAGIC = b"binsbom-strindex-2\n"
MAX_SOURCES = 20


def key(s: bytes) -> int:
    return int.from_bytes(hashlib.blake2b(s, digest_size=8).digest(), "little")


class StringIndex:
    def __init__(self, sources: list[str], keys: array, ids: array, common: array):
        self.sources, self.keys, self.ids, self.common = sources, keys, ids, common

    @classmethod
    def build(cls, per_source: dict[str, Callable[[], Iterable[int]]], max_sources: int = MAX_SOURCES) -> StringIndex:
        """per_source: name -> function giving its distinct string keys. Sorts one 1/256 slice at a time."""
        names = sorted(per_source)
        if len(names) > 1 << 16:
            raise ValueError("source numbers are 16 bits")
        buckets = [array("Q") for _ in range(256)], [array("H") for _ in range(256)]
        for i, n in enumerate(names):
            for k in per_source[n]():
                b = k >> 56
                buckets[0][b].append(k)
                buckets[1][b].append(i)
        keys, ids, common = array("Q"), array("H"), array("Q")
        for b in range(256):
            rows = sorted(zip(buckets[0][b], buckets[1][b]))
            buckets[0][b] = buckets[1][b] = None
            i = 0
            while i < len(rows):
                j = i
                while j < len(rows) and rows[j][0] == rows[i][0]:
                    j += 1
                if j - i <= max_sources:
                    keys.extend(r[0] for r in rows[i:j])
                    ids.extend(r[1] for r in rows[i:j])
                else:
                    common.append(rows[i][0])
                i = j
        return cls(names, keys, ids, common)

    def save(self, path: Path, **meta) -> None:
        head = json.dumps({**meta, "n": len(self.keys), "common": len(self.common), "sources": self.sources}).encode()
        path.write_bytes(MAGIC + head + b"\n" + self.keys.tobytes() + self.ids.tobytes()
                         + self.common.tobytes())

    @classmethod
    def load(cls, path: Path) -> StringIndex:
        with open(path, "rb") as f:
            if f.readline() != MAGIC:
                raise ValueError(f"{path}: not a string index")
            head = json.loads(f.readline())
            keys, ids, common = array("Q"), array("H"), array("Q")
            keys.frombytes(f.read(8 * head["n"]))
            ids.frombytes(f.read(2 * head["n"]))
            common.frombytes(f.read(8 * head["common"]))
        if len(keys) != head["n"] or len(ids) != head["n"] or len(common) != head["common"]:
            raise ValueError(f"{path}: truncated")
        return cls(head["sources"], keys, ids, common)

    def holders(self, s: bytes) -> list[str]:
        k = key(s)
        i = bisect_left(self.keys, k)
        out = []
        while i < len(self.keys) and self.keys[i] == k:
            out.append(self.sources[self.ids[i]])
            i += 1
        return out

    def rank(self, strings: Iterable[bytes], top: int, absent: Callable[[str], bool] = lambda s: False) -> list[str]:
        """The `top` best sources. `absent`: sources to treat as if they were not indexed."""
        score: dict[str, Fraction] = {}
        for s in strings:
            held = [h for h in self.holders(s) if not absent(h)]
            for h in held:
                score[h] = score.get(h, Fraction(0)) + Fraction(1, len(held))
        return sorted(score, key=lambda h: (-score[h], h))[:top]

    def is_common(self, s: bytes) -> bool:
        k = key(s)
        i = bisect_left(self.common, k)
        return i < len(self.common) and self.common[i] == k

    def share(self, strings: Iterable[bytes], source: str) -> Fraction:
        """Part of the strings, common ones left out, that `source` holds; 0 when none are left."""
        told = [s for s in strings if not self.is_common(s)]
        return Fraction(sum(source in self.holders(s) for s in told), max(len(told), 1))
