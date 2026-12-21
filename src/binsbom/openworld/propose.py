"""Name proposals from a file's self-describing strings (plan §2.2 step 1).

Rules, highest priority first. Each yields a *token*; tokens are mapped to source
packages by `debian.Sources.map_token` only.

1. source path   `.../<name>[-<version>]/(src|lib)/.../<file>.(c|cc|cpp)`
2. banner        `<name> <d>.<d>`  or  `<name>-<d>.<d>`  (optionally `v` before the digits)
3. copyright     every word of a string that contains `Copyright`, `(c)` or `©`
4. error prefix  a string that starts with `<name>: `
5. user agent    `<name>/<d>.<d>`

The plan text listed `/` among the banner separators; it is given to rule 5 alone so
that one string is not proposed twice under two rules.

Ordering: rule priority, then the string's first offset in the file, then source name.
Each source package keeps its best position. At most `spec.TOP_CANDIDATES` per file.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import spec
from .debian import Sources

_NAME = rb"[A-Za-z][A-Za-z0-9+_.-]{1,40}"
RULES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("source-path", re.compile(rb"(?:^|/)([A-Za-z0-9][A-Za-z0-9+_.]*(?:-[A-Za-z][A-Za-z0-9+_.]*)*)"
                               rb"(?:-v?\d[A-Za-z0-9.~+_-]*)?/(?:src|lib)/(?:[^\s/]+/)*[^\s/]+\.(?:c|cc|cpp)$")),
    ("banner", re.compile(rb"(?:^|[\s(\[])(" + _NAME + rb")(?: |-)v?\d+\.\d+")),
    ("copyright", re.compile(rb"(?i)(?:copyright|\(c\)|\xc2\xa9)")),
    ("error-prefix", re.compile(rb"^(" + _NAME + rb"): ")),
    ("user-agent", re.compile(rb"(?:^|\s)(" + _NAME + rb")/v?\d+\.\d+")),
)
PRIORITY = {name: i for i, (name, _) in enumerate(RULES)}
_WORD = re.compile(rb"[A-Za-z][A-Za-z0-9+_-]{2,40}")
# words that are never a project name in these positions (directory names, licence prose)
STOP = frozenset(b"""usr build home tmp src lib opt root debian workspace source sources local
the and for all inc ltd llc gmbh corp rights reserved copyright by with see version license
licence licensed under foundation software free public general gnu terms other others contributors
authors author developers project team and/or from this program distributed is are was""".split())


@dataclass(frozen=True)
class Candidate:
    source: str
    rule: str
    offset: int
    token: str
    string: bytes


def _tokens(rule: str, pat: re.Pattern[bytes], s: bytes) -> list[bytes]:
    if rule == "copyright":
        if not pat.search(s):
            return []
        return [w for w in _WORD.findall(s) if w.lower() not in STOP]
    return [m.group(1) for m in pat.finditer(s) if m.group(1).lower() not in STOP]


def fired(strings: dict[bytes, int]) -> dict[bytes, list[tuple[str, bytes]]]:
    """string -> [(rule, token)] for every string a rule matched (mapped or not)."""
    out: dict[bytes, list[tuple[str, bytes]]] = {}
    for s in strings:
        hits = [(rule, tok) for rule, pat in RULES for tok in _tokens(rule, pat, s)]
        if hits:
            out[s] = hits
    return out


def propose(strings: dict[bytes, int], sources: Sources,
            top: int = spec.TOP_CANDIDATES) -> tuple[list[Candidate], set[bytes]]:
    """(ranked candidates, every string a rule matched). The second set is removed from
    corroboration so the evidence that named a candidate cannot also confirm it."""
    hits = fired(strings)
    best: dict[str, Candidate] = {}
    for s, pairs in hits.items():
        off = strings[s]
        for rule, tok in pairs:
            token = tok.decode("ascii", "replace")
            for src in sources.map_token(token):
                c = Candidate(src, rule, off, token, s)
                old = best.get(src)
                if old is None or _key(c) < _key(old):
                    best[src] = c
    ranked = sorted(best.values(), key=_key)[:top]
    return ranked, set(hits)


def _key(c: Candidate):
    return (PRIORITY[c.rule], c.offset, c.source)
