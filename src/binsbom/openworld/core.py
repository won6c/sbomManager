"""Open-world identification, one decision flow for engines 2 and 3.

An engine is a `Config`: which proposers run, the corroboration parameters, how many candidates are
checked, and the top-1 rule. `decide` is the only implementation of the flow
propose -> corroborate every candidate -> top-1 or an abstain reason; `propose2.decide2` and
`propose3.decide3` are kept as the names the frozen measurements used and give the same decisions
(checked row by row against presence3's and presence4's runs: evaluations/openworld_regression.py).

Proposers, in the order they are applied (a source keeps its smallest key; equal keys keep the first):
  soname  tier 1, order (i, 0)   DT_SONAME tokens                          (selfname)
  rules   tier 2                 v1's five rules minus generic tokens; every string a rule matched is
                                 removed from corroboration                (propose)
  words   tier 3                 words naming a source package minus generic words, by string count
  path    tier 4                 file base name (ablation only)
  loader  tier 1, order (-1, i)  names a language runtime requires a module to export (selfname2)
Engine 1 (`corroborate.decide`, five rules, top 5, no tiers) is separate and unchanged.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from fractions import Fraction

from . import elfread
from .corroborate import Check, Decision, Params, Unavailable, corroborate
from .debian import Sources
from .propose import PRIORITY, fired
from .propose2 import Candidate2, _base_tokens, words
from .selfname import soname, soname_tokens
from .selfname2 import exports, loader_tokens
from .strings import Index, strings_of

TIES = ("weight", "tier", "ratio")
PROPOSERS = ("loader", "soname", "rules", "words", "path")


@dataclass(frozen=True)
class Facts:
    strings: Mapping[bytes, int]
    soname: str | None
    exports: tuple[str, ...]
    path: str | None = None


def facts(data: bytes, path: str | None = None, with_exports: bool = True) -> Facts | None:
    """What the engines read from a file; None when it is not an ELF file."""
    try:
        elf = elfread.parse(data)
    except elfread.ElfError:
        return None
    return Facts(strings_of(data, elf), soname(data), tuple(exports(data)) if with_exports else (), path)


@dataclass(frozen=True)
class Config:
    params: Params
    G: int = 10
    N: int = 10
    proposers: tuple[str, ...] = ("soname", "rules", "words")
    tie: str = "weight"
    veto: bool = False

    def __post_init__(self):
        if set(self.proposers) - set(PROPOSERS):
            raise ValueError(f"unknown proposer in {self.proposers}")
        if self.tie not in TIES:
            raise ValueError(f"unknown tie rule {self.tie!r}")


V1_PARAMS = Params(5, 5, Fraction(8))                      # presence2's frozen selection
ENGINES = {
    2: Config(V1_PARAMS, 10, 10, ("soname", "rules", "words"), "weight"),             # presence3
    3: Config(V1_PARAMS, 10, 10, ("soname", "rules", "words", "loader"), "weight"),   # presence4
}


def propose(f: Facts, sources: Sources, generic: Mapping[str, int], cfg: Config):
    """(ranked candidates cut to N, strings removed from corroboration, whether anything was proposed)."""
    best: dict[str, Candidate2] = {}

    def add(c: Candidate2) -> None:
        old = best.get(c.source)
        if old is None or c.key < old.key:
            best[c.source] = c

    on = set(cfg.proposers)
    proposed_any = False
    removed: set[bytes] = set()
    if "soname" in on and f.soname:
        for i, t in enumerate(soname_tokens(f.soname)):
            proposed_any = True
            for src in sources.map_token(t):
                add(Candidate2(src, "soname", 1, (i, 0), t, None))
    if "rules" in on:
        hits = fired(dict(f.strings))
        removed = set(hits)
        for st, pairs in hits.items():
            for rule, tok in pairs:
                t = tok.decode("ascii", "replace")
                proposed_any = True
                if generic.get(t.lower(), 0) >= cfg.G:
                    continue
                for src in sources.map_token(t):
                    add(Candidate2(src, rule, 2, (PRIORITY[rule], f.strings[st]), t, st))
    if "words" in on:
        for t, (n, off) in words(f.strings).items():
            if generic.get(t, 0) >= cfg.G:
                continue
            srcs = sources.map_token(t)
            if srcs:
                proposed_any = True
            for src in srcs:
                add(Candidate2(src, "word", 3, (-n, off), t, None))
    if "path" in on and f.path:
        for t in _base_tokens(f.path):
            for src in sources.map_token(t):
                proposed_any = True
                add(Candidate2(src, "path", 4, (0, 0), t, None))
    if "loader" in on:
        for i, (kind, tok) in enumerate(loader_tokens(list(f.exports), f.soname)):
            proposed_any = True
            for src in sources.map_token(tok):
                add(Candidate2(src, f"loader-{kind}", 1, (-1, i), tok, None))
    ranked = sorted(best.values(), key=lambda c: c.key)[:cfg.N]
    return ranked, removed, proposed_any


def _ratio(ch: Check) -> Fraction:
    return Fraction(len(ch.matched), max(len(ch.v), 1))


def decide(f: Facts, cfg: Config, sources: Sources, literals_for: Callable[[str], set[bytes]],
           df: Mapping[bytes, int], generic: Mapping[str, int]) -> Decision:
    target = Index(dict(f.strings))
    cands, removed, proposed_any = propose(f, sources, generic, cfg)
    if not cands:
        exports_seen = bool(f.exports) and "loader" in cfg.proposers
        if not f.strings and not f.soname and not exports_seen:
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
        d.checks.append(corroborate(c, lits, target, removed, df, cfg.params))
    accepted = [ch for ch in d.checks if ch.status == "accepted"]
    if cfg.veto and any(c.tier == 1 and c.rule.startswith("loader-") for c in cands) \
            and not any(ch.candidate.rule.startswith("loader-") for ch in accepted):
        d.abstain_b = "self-name-rejected"
        d.residue = 1.0
        return d
    if accepted:
        rank = {c.source: i for i, c in enumerate(cands)}
        if cfg.tie == "tier":
            best = min(accepted, key=lambda ch: (ch.candidate.tier, -ch.weight, rank[ch.candidate.source]))
        elif cfg.tie == "ratio":
            best = max(accepted, key=lambda ch: (_ratio(ch), ch.weight, -rank[ch.candidate.source]))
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


def identify(data: bytes, cfg: Config, sources: Sources, literals_for: Callable[[str], set[bytes]],
             df: Mapping[bytes, int], generic: Mapping[str, int], path: str | None = None) -> Decision:
    f = facts(data, path, with_exports="loader" in cfg.proposers)
    if f is None:
        return Decision([], None, None, abstain_a="not-elf", abstain_b="not-elf")
    return decide(f, cfg, sources, literals_for, df, generic)
