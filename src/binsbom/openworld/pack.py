"""Everything engine 5 looks up, in one file of hashes: no source text, no network, no literal sets.

`corroborate` intersects a source's upstream literals with the file's strings. Here the file's strings are looked
up instead: a hash table gives the sources that hold each one. Needles, proposing strings and background counts are
tested on the file's own bytes, so matched strings and weights are the same. Two results need more than the
matched strings: |V| of the small-source ratio rule comes from counts stored per source and token, and the residue
hashes every suffix of the file's strings. tests: evaluations/pack_equivalence.py (row by row on spent files).

Go files are not covered: their strings run together, so literals are searched as substrings, which needs the text.

File: MAGIC, a JSON line, then little-endian arrays: string keys (u64, sorted, one per holder), holder numbers (u16),
background keys (u64, sorted), background counts (u32). It is mapped, not read.
"""
from __future__ import annotations

import json
import mmap
import sys
from bisect import bisect_left
from collections.abc import Callable, Iterable, Mapping
from fractions import Fraction
from functools import lru_cache
from pathlib import Path

from .corroborate import Check, Params, Unavailable, df_key
from .debian import NameMap
from .strindex import MAX_SOURCES, StringIndex
from .strings import MIN_LEN, Index

MAGIC = b"binsbom-openworld-pack-1\n"
GO_FILE = "go-needs-source"


class Background(Mapping):
    """df_key -> number of background sources (absent: 0 or 1)."""

    def __init__(self, keys, counts):
        self._k, self._c = keys, counts

    def __getitem__(self, k: bytes) -> int:
        x = int.from_bytes(k, "big")
        i = bisect_left(self._k, x)
        if i < len(self._k) and self._k[i] == x:
            return self._c[i]
        raise KeyError(k)

    def __iter__(self):
        return (x.to_bytes(8, "big") for x in self._k)

    def __len__(self) -> int:
        return len(self._k)


class PackIndex(StringIndex):
    """The string index over a table that also keeps the holders of common strings."""

    def __init__(self, sources: list[str], keys, ids):
        super().__init__(sources, keys, ids, common=())
        self.all_holders = lru_cache(maxsize=1 << 17)(self._all_holders)

    def _all_holders(self, s: bytes) -> tuple[str, ...]:
        return tuple(super().holders(s))

    def holders(self, s: bytes) -> tuple[str, ...]:
        got = self.all_holders(s)
        return got if len(got) <= MAX_SOURCES else ()

    def is_common(self, s: bytes) -> bool:
        return len(self.all_holders(s)) > MAX_SOURCES


class HashedV:
    """A candidate's V, known by membership and size only."""

    def __init__(self, holds: Callable[[bytes], bool], size: int):
        self.holds, self.size = holds, size

    def __len__(self) -> int:
        return self.size

    def __contains__(self, s: bytes) -> bool:
        return self.holds(s)


class HashedLiterals:
    """What a literal provider returns for a source of the pack; `core.decide` calls `corroborate`."""

    def __init__(self, pack: Pack, source: str):
        self.pack, self.source = pack, source

    def corroborate(self, c, target: Index, proposed: set[bytes], df: Mapping[bytes, int], p: Params) -> Check:
        if p.D != self.pack.D:
            raise ValueError(f"the pack was built for D = {self.pack.D}")
        needles = {c.token.lower().encode(), c.source.lower().encode()}

        def literal(s: bytes) -> bool:
            return (self.source in self.pack.index.all_holders(s) and not any(n in s.lower() for n in needles)
                    and df.get(df_key(s), 0) <= p.D)

        matched = sorted(s for s in target.full if s not in proposed and literal(s))
        weight = sum((Fraction(1, max(df.get(df_key(s), 0), 1)) for s in matched), Fraction(0))
        size = self.pack.count(self.source, c.token) - sum(map(literal, proposed))
        ok = len(matched) >= p.k and weight >= p.theta
        return Check(c, "accepted" if ok else "not-corroborated", tuple(matched), weight,
                     HashedV(lambda s: s not in proposed and literal(s), size))


class Pack:
    def __init__(self, head: dict, keys, ids, df_keys, df_counts):
        self.meta, self.D = head["meta"], head["D"]
        self.index = PackIndex(head["indexed"], keys, ids)
        self.sources = NameMap({n: {head["sources"][i] for i in v} for n, v in head["names"].items()})
        self.df, self.generic = Background(df_keys, df_counts), head["generic"]
        self._indexed, self._status = set(head["indexed"]), head["status"]
        self._counts, self._exceptions = head["counts"], head["exceptions"]

    @classmethod
    def load(cls, path: Path) -> Pack:
        if sys.byteorder != "little":
            raise ValueError("the pack is little-endian")
        with open(path, "rb") as f:
            if f.readline() != MAGIC:
                raise ValueError(f"{path}: not an open-world pack")
            head = json.loads(f.readline())
            at = f.tell()
            view = memoryview(mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ))
        parts = []
        for n, code, width in ((head["n"], "Q", 8), (head["n"], "H", 2), (head["n_df"], "Q", 8), (head["n_df"], "I", 4)):
            parts.append(view[at:at + n * width].cast(code) if at + n * width <= len(view) else None)
            at += n * width
        if at != len(view):
            raise ValueError(f"{path}: truncated")
        return cls(head, *parts)

    def count(self, source: str, token: str) -> int:
        """Literals of `source` with df <= D that hold neither `token` nor the source's name."""
        return self._exceptions.get(source, {}).get(token.lower(), self._counts[source])

    def literals_for(self, source: str) -> HashedLiterals:
        if source in self._indexed:
            return HashedLiterals(self, source)
        raise Unavailable(self._status.get(source, "not-indexed"), source)


def tokens_of(names: Iterable[str]) -> set[str]:
    """Every token `NameMap.map_token` maps to a source that has these (lower-case) names."""
    out = set()
    for n in names:
        out |= {n, "lib" + n}
        if n.startswith("lib") and len(n) > 3:
            out.add(n[3:])
    return out


def count_without(literals: Iterable[bytes], source: str, tokens: Iterable[str]) -> tuple[int, dict[str, int]]:
    """(literals without the source's name, {token: literals with neither} where that differs)."""
    low = [s.lower() for s in literals]
    name = source.lower().encode()
    low = [s for s in low if name not in s]
    text, out = b"\n".join(low), {}                       # literals hold no newline (strings.normalise)
    for t in tokens:
        b, n, i = t.encode(), 0, 0
        while (i := text.find(b, i)) >= 0:
            n += 1
            i = text.find(b"\n", i)
            if i < 0:
                break
        if n:
            out[t] = len(low) - n
    return len(low), out


def suffix_residue(target: Index, explained: Callable[[bytes], bool]) -> float | None:
    """`Index.residue` for an explained set known by membership only."""
    whole = target.total_bytes()
    if not whole:
        return None
    total = 0
    for t in target.full:
        for i in range(len(t) - MIN_LEN + 1):
            if explained(t[i:]):
                total += len(t) - i
                break
    return 1 - total / whole


def write(path: Path, head: dict, keys, ids, df_keys, df_counts) -> None:
    head = {**head, "n": len(keys), "n_df": len(df_keys)}
    with open(path, "wb") as f:
        f.write(MAGIC + json.dumps(head, separators=(",", ":"), sort_keys=True).encode() + b"\n")
        for a in (keys, ids, df_keys, df_counts):
            a.tofile(f)
