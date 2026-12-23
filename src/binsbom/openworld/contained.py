"""Engine 6: engine 5's name gets a role, and the libraries linked into the file are listed.

Role: a name that explains at least `built_from` of the file's telling strings (strindex.share) is what the file is
built from; below that the claim is only that the file contains code of it.

Contained list: take away the strings held by the sources recorded so far, rank the sources on the rest, and
corroborate the best one there with the usual k and theta. It is recorded when its weight is `margin` times what any
other source reaches on the strings it matched. When others are too close (a source that copied the library holds the
same strings), the group is recorded as ambiguous and nothing is named. Either way the best one's strings are taken away
before the next round. Repeat until the best one fails, at most `limit` times.
Needs only the pack. Go files get no list: their strings are not separated. evaluations/presence8/PLAN.md.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from fractions import Fraction

from .core import Facts
from .corroborate import Decision, Params, df_key

BUILT_FROM, CONTAINS = "built-from", "contains"


@dataclass(frozen=True)
class Rule:
    margin: Fraction
    built_from: Fraction = Fraction(1, 5)
    limit: int = 10


@dataclass(frozen=True)
class Found:
    source: str
    matched: tuple[bytes, ...]
    weight: Fraction


@dataclass
class Contents:
    role: str | None = None                                     # of the decision's name
    share: Fraction | None = None
    contains: list[Found] = field(default_factory=list)
    ambiguous: list[list[str]] = field(default_factory=list)       # best first, then by weight
    limit_reached: bool = False


def weights(strings: Iterable[bytes], index, df: Mapping[bytes, int], D: int) -> dict[str, tuple[Fraction, list[bytes]]]:
    """source -> (weight, matched strings), counted as `corroborate` does: strings with df <= D that do not hold
    the source's own name."""
    out: dict[str, tuple[Fraction, list[bytes]]] = {}
    for s in sorted(strings):
        n = df.get(df_key(s), 0)
        if n > D:
            continue
        low = s.lower()
        for h in index.all_holders(s):
            if h.lower().encode() not in low:
                w, m = out.get(h, (Fraction(0), []))
                m.append(s)
                out[h] = w + Fraction(1, max(n, 1)), m
    return out


def contents(f: Facts, d: Decision, index, df: Mapping[bytes, int], p: Params, rule: Rule) -> Contents:
    out = Contents()
    if f.blob:
        out.role = BUILT_FROM if d.top_b else None                  # named by its build path (core.decide)
        return out
    rest = set(f.strings)

    def take(source: str) -> None:
        rest.difference_update([s for s in rest if source in index.all_holders(s)])

    if d.top_b:
        out.share = index.share(f.strings, d.top_b)
        out.role = BUILT_FROM if out.share >= rule.built_from else CONTAINS
        take(d.top_b)
    for _ in range(rule.limit):
        top = index.rank(rest, 1)
        if not top:
            return out
        weight, matched = weights(rest, index, df, p.D).get(top[0], (Fraction(0), []))
        if len(matched) < p.k or weight < p.theta:
            return out
        w = weights(matched, index, df, p.D)                        # who else explains the same strings
        near = sorted((h for h in w if h != top[0] and w[h][0] * rule.margin > weight), key=lambda h: (-w[h][0], h))
        if near:
            out.ambiguous.append([top[0], *near])
        else:
            out.contains.append(Found(top[0], tuple(matched), weight))
        take(top[0])
    out.limit_reached = True
    return out
