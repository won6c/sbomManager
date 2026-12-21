"""Open-world identification v2: tiered name proposals and the top-1 tie rule.

v1 (`propose.py`, `corroborate.decide`) is unchanged and stays runnable; this module only adds.
The acceptance test is v1's `corroborate()` as is.

Tiers (lower is stronger):
  1 soname  DT_SONAME tokens (`selfname.soname_tokens`), the name a shared library gives itself
  2 rules   v1's five rules, minus generic tokens
  3 word    any word `[A-Za-z][A-Za-z0-9+_-]{3,40}` of the file's strings that names a source
            package, minus generic words; ranked by the number of strings containing it
  4 path    the file's base name (ablation only: Debian executables are often named after their
            package, so this tier is favourable to Debian and is off unless asked for)

Generic: a token or word that names some source package and occurs in the strings of at least
G background source packages (`generic` maps lower-cased word -> number of background sources).
Evidence independence: as in v1, every string a v1 rule matched is removed from corroboration,
and `corroborate()` removes every string containing the candidate's token or source name, which
covers the strings that proposed a word-tier or path-tier candidate. Strings holding the word of
some *other* candidate stay: removing them would delete unrelated evidence.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from . import elfread
from .corroborate import Check, Decision, Params, Unavailable, corroborate
from .debian import Sources
from .propose import PRIORITY, fired
from .selfname import soname, soname_tokens
from .strings import Index, strings_of

WORD = re.compile(rb"[A-Za-z][A-Za-z0-9+_-]{3,40}")
TIES = ("weight", "tier")


@dataclass(frozen=True)
class Candidate2:
    source: str
    rule: str
    tier: int
    order: tuple
    token: str
    string: bytes | None

    @property
    def key(self) -> tuple:
        return (self.tier, *self.order, self.source)


@dataclass(frozen=True)
class Settings:
    params: Params                 # v1's corroboration parameters
    G: int                         # generic threshold (background sources)
    N: int                         # candidates per file
    tie: str = "weight"            # weight | tier
    path: bool = False             # tier-4 ablation


def words(strings: Mapping[bytes, int]) -> dict[str, tuple[int, int]]:
    """lower-cased word -> (number of strings containing it, first offset)."""
    out: dict[str, tuple[int, int]] = {}
    for s, off in strings.items():
        for w in {m.lower() for m in WORD.findall(s)}:
            t = w.decode("ascii")
            n, o = out.get(t, (0, off))
            out[t] = (n + 1, min(o, off))
    return out


def vocabulary(strings: Mapping[bytes, int], sources: Sources) -> set[str]:
    """Every rule token or word of a file that names some source package (for the generic table)."""
    out = set()
    for pairs in fired(dict(strings)).values():
        for _rule, tok in pairs:
            t = tok.decode("ascii", "replace").lower()
            if sources.map_token(t):
                out.add(t)
    for t in words(strings):
        if sources.map_token(t):
            out.add(t)
    return out


def _base_tokens(path: str) -> list[str]:
    base = path.rsplit("/", 1)[-1]
    base = re.sub(r"\.so(\.[0-9.]+)?$", "", base)
    base = re.sub(r"\.[A-Za-z0-9]{1,5}$", "", base)
    return [base.lower()] if base else []


def propose2(strings: Mapping[bytes, int], sources: Sources, so: str | None,
             generic: Mapping[str, int], s: Settings,
             path: str | None = None) -> tuple[list[Candidate2], set[bytes], bool]:
    """(ranked candidates, strings removed from corroboration, whether anything was proposed)."""
    best: dict[str, Candidate2] = {}

    def add(c: Candidate2) -> None:
        old = best.get(c.source)
        if old is None or c.key < old.key:
            best[c.source] = c

    proposed_any = False
    if so:
        for i, t in enumerate(soname_tokens(so)):
            proposed_any = True
            for src in sources.map_token(t):
                add(Candidate2(src, "soname", 1, (i, 0), t, None))
    hits = fired(dict(strings))
    removed = set(hits)
    for st, pairs in hits.items():
        for rule, tok in pairs:
            t = tok.decode("ascii", "replace")
            proposed_any = True
            if generic.get(t.lower(), 0) >= s.G:
                continue
            for src in sources.map_token(t):
                add(Candidate2(src, rule, 2, (PRIORITY[rule], strings[st]), t, st))
    for t, (n, off) in words(strings).items():
        if generic.get(t, 0) >= s.G:
            continue
        srcs = sources.map_token(t)
        if srcs:
            proposed_any = True
        for src in srcs:
            add(Candidate2(src, "word", 3, (-n, off), t, None))
    if s.path and path:
        for t in _base_tokens(path):
            for src in sources.map_token(t):
                proposed_any = True
                add(Candidate2(src, "path", 4, (0, 0), t, None))
    ranked = sorted(best.values(), key=lambda c: c.key)[:s.N]
    return ranked, removed, proposed_any


def decide2(strings: Mapping[bytes, int], so: str | None, sources: Sources,
            literals_for: Callable[[str], set[bytes]], df: Mapping[bytes, int],
            generic: Mapping[str, int], s: Settings, path: str | None = None) -> Decision:
    target = Index(dict(strings))
    cands, removed, proposed_any = propose2(strings, sources, so, generic, s, path)
    if not cands:
        if not strings and not so:
            reason = "no-strings"
        else:
            reason = "unmapped" if proposed_any else "no-proposal"
        return Decision([], None, None, abstain_a=reason, abstain_b=reason, residue=1.0)
    d = Decision(cands, cands[0].source, None)
    for c in cands:
        try:
            lits = literals_for(c.source)
        except Unavailable as e:
            d.checks.append(Check(c, e.reason))
            continue
        d.checks.append(corroborate(c, lits, target, removed, df, s.params))
    accepted = [ch for ch in d.checks if ch.status == "accepted"]
    if accepted:
        rank = {c.source: i for i, c in enumerate(cands)}
        if s.tie == "tier":
            best = min(accepted, key=lambda ch: (ch.candidate.tier, -ch.weight, rank[ch.candidate.source]))
        else:
            best = max(accepted, key=lambda ch: (ch.weight, -rank[ch.candidate.source]))
        d.top_b = best.candidate.source
        d.unconfirmed = [ch.candidate.source for ch in accepted if ch is not best]
        d.residue = target.residue(set(best.v) | removed)
    else:
        statuses = {ch.status for ch in d.checks}
        d.abstain_b = "not-corroborated" if "not-corroborated" in statuses else sorted(statuses)[0]
        d.residue = 1.0
    return d


def identify_bytes_v2(data: bytes, sources: Sources, literals_for: Callable[[str], set[bytes]],
                      df: Mapping[bytes, int], generic: Mapping[str, int], s: Settings,
                      path: str | None = None) -> Decision:
    try:
        elf = elfread.parse(data)
    except elfread.ElfError:
        return Decision([], None, None, abstain_a="not-elf", abstain_b="not-elf")
    return decide2(strings_of(data, elf), soname(data), sources, literals_for, df, generic, s, path)
