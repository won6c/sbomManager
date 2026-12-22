"""Open-world identification, one decision flow for engines 2 to 5.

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
  go      tier 1, order (-2, i)  the build path in `.go.buildinfo` (gofile)
Options (off in engines 2 and 3, on in engine 4; presence5 PLAN §2): a Go file is corroborated with Go literals by
substring against Go background frequencies (`go`); hosts and frameworks the file's own symbols rule
out cannot be the top-1 (`exclude`, hosts.py); small sources may be accepted on a share of V (`ratio`).
With an index rule (`index`, presence6) the sources that share the most rare strings with the file join as
extra candidates (strindex). They displace nobody, and are accepted only at a higher weight and with a margin
over every other candidate, since the strings that ranked them also confirm them; `share` also asks that the
candidate explain enough of the file, the only sign left when the true source is not indexed.
Engine 1 (`corroborate.decide`, five rules, top 5, no tiers) is separate and unchanged.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from fractions import Fraction

from . import elfread, hosts
from .corroborate import Check, Decision, Params, Unavailable, corroborate
from .debian import Sources
from .propose import PRIORITY, fired
from .propose2 import Candidate2, _base_tokens, words
from .selfname import soname, soname_tokens
from .pack import HashedLiterals, HashedV, suffix_residue
from .gofile import GoBackground, buildinfo_path, go_tokens, is_go, search_space
from .selfname2 import exports, imports, loader_tokens
from .strings import Index, strings_of

TIES = ("weight", "tier", "ratio")
PROPOSERS = ("loader", "soname", "rules", "words", "path", "go")


@dataclass(frozen=True)
class Facts:
    strings: Mapping[bytes, int]
    soname: str | None
    exports: tuple[str, ...]
    path: str | None = None
    imports: tuple[str, ...] = ()
    go_path: str | None = None
    blob: bytes = b""                    # a Go file's string-bearing bytes (empty: not read / not Go)


def facts(data: bytes, path: str | None = None, with_exports: bool = True,
          with_go: bool = False) -> Facts | None:
    """What the engines read from a file; None when it is not an ELF file."""
    try:
        elf = elfread.parse(data)
    except elfread.ElfError:
        return None
    go = with_go and is_go(data)
    return Facts(strings_of(data, elf), soname(data), tuple(exports(data)) if with_exports else (), path,
                 tuple(imports(data)) if with_exports else (),
                 buildinfo_path(data) if go else None, search_space(data) if go else b"")


@dataclass(frozen=True)
class IndexRule:
    theta: Fraction                      # least weight of an index candidate
    margin: Fraction                     # weight >= margin * the weight of any other candidate
    top: int = 5
    share: Fraction = Fraction(0)        # least part of the file's telling strings it must hold


@dataclass(frozen=True)
class Config:
    params: Params
    G: int = 10
    N: int = 10
    proposers: tuple[str, ...] = ("soname", "rules", "words")
    tie: str = "weight"
    veto: bool = False
    exclude: bool = False
    ratio: tuple[int, Fraction] | None = None        # (m, r): accept |V| <= RATIO_VMAX, matched >= m, share >= r
    index: IndexRule | None = None
    name_share: Fraction = Fraction(0)   # least share (strindex) of a candidate proposed from a string

    def __post_init__(self):
        if set(self.proposers) - set(PROPOSERS):
            raise ValueError(f"unknown proposer in {self.proposers}")
        if self.tie not in TIES:
            raise ValueError(f"unknown tie rule {self.tie!r}")
        if self.name_share and self.index is None:
            raise ValueError("name_share needs an index rule")


RATIO_VMAX = 200
STRING_RULES = frozenset({"word", *PRIORITY})
V1_PARAMS = Params(5, 5, Fraction(8))                      # presence2's frozen selection
ENGINES = {
    2: Config(V1_PARAMS, 10, 10, ("soname", "rules", "words"), "weight"),             # presence3
    3: Config(V1_PARAMS, 10, 10, ("soname", "rules", "words", "loader"), "weight"),   # presence4
    4: Config(V1_PARAMS, 10, 10, ("soname", "rules", "words", "loader", "go"), "weight",
              exclude=True, ratio=(2, Fraction(3, 10))),                              # presence5
}
ENGINES[5] = replace(ENGINES[4], index=IndexRule(Fraction(8), Fraction(3), share=Fraction(3, 10)),
                     name_share=Fraction(1, 20))                                      # presence6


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
    if "go" in on and f.go_path:
        for i, tok in enumerate(go_tokens(f.go_path)):
            proposed_any = True
            for src in sources.map_token(tok):
                add(Candidate2(src, "go-path", 1, (-2, i), tok, None))
    ranked = sorted(best.values(), key=lambda c: c.key)[:cfg.N]
    return ranked, removed, proposed_any


def index_candidates(f: Facts, cfg: Config, index, known: list[Candidate2]) -> list[Candidate2]:
    """Sources ranked by shared rare strings that no other proposer named. Not for Go files: their strings
    are not separated, so they cannot be looked up."""
    if cfg.index is None or f.blob:
        return []
    if index is None:
        raise ValueError("a config with an index rule needs the index")
    have = {c.source for c in known}
    return [Candidate2(src, "index", 5, (i, 0), src, None)
            for i, src in enumerate(index.rank(f.strings, cfg.index.top)) if src not in have]


def _index_rule(checks: list[Check], rule: IndexRule, strings, index) -> None:
    for ch in checks:
        if ch.candidate.rule == "index" and ch.status == "accepted":
            rival = max((o.weight for o in checks if o is not ch), default=Fraction(0))
            if (ch.weight < rule.theta or ch.weight < rule.margin * rival
                    or rule.share and index.share(strings, ch.candidate.source) < rule.share):
                ch.status = "not-corroborated"


def _name_share_rule(checks: list[Check], least: Fraction, strings, index) -> None:
    """A source the file merely mentions must also explain part of it. Not for soname and loader candidates:
    there the file declares its own name. A source missing from the index has share 0."""
    for ch in checks:
        if (ch.candidate.rule in STRING_RULES and ch.status == "accepted"
                and index.share(strings, ch.candidate.source) < least):
            ch.status = "not-corroborated"


def _ratio(ch: Check) -> Fraction:
    return Fraction(len(ch.matched), max(len(ch.v), 1))


def corroborate_go(c: Candidate2, literals: set[bytes], blob: bytes, removed: set[bytes],
                   bg: GoBackground, p: Params) -> Check:
    """`corroborate` for a Go file: presence = substring of the file's string bytes; df = background."""
    needles = {c.token.lower().encode(), c.source.lower().encode()}
    v = frozenset(s for s in literals if s not in removed and not any(n in s.lower() for n in needles))
    matched = sorted(s for s in v if s in blob and bg.df(s) <= p.D)
    weight = sum((Fraction(1, max(bg.df(s), 1)) for s in matched), Fraction(0))
    ok = len(matched) >= p.k and weight >= p.theta
    return Check(c, "accepted" if ok else "not-corroborated", tuple(matched), weight, v)


def decide(f: Facts, cfg: Config, sources: Sources, literals_for: Callable[[str], set[bytes]],
           df: Mapping[bytes, int], generic: Mapping[str, int],
           go_literals_for: Callable[[str], set[bytes]] | None = None,
           go_bg: GoBackground | None = None, index=None) -> Decision:
    target = Index(dict(f.strings))
    go_file = "go" in cfg.proposers and bool(f.blob)
    if go_file and (go_literals_for is None or go_bg is None):
        raise ValueError("a Go config needs go_literals_for and go_bg")
    cands, removed, proposed_any = propose(f, sources, generic, cfg)
    cands = cands + index_candidates(f, cfg, index, cands)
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
            lits = (go_literals_for if go_file else literals_for)(c.source)
        except Unavailable as e:
            d.checks.append(Check(c, e.reason))
            continue
        if go_file:
            ch = corroborate_go(c, lits, f.blob, removed, go_bg, cfg.params)
        else:
            if isinstance(lits, HashedLiterals):
                ch = lits.corroborate(c, target, removed, df, cfg.params)
            else:
                ch = corroborate(c, lits, target, removed, df, cfg.params)
            if cfg.ratio and c.rule != "index" and ch.status == "not-corroborated" and 0 < len(ch.v) <= RATIO_VMAX:
                m, r = cfg.ratio
                if len(ch.matched) >= m and Fraction(len(ch.matched), len(ch.v)) >= r:
                    ch.status = "accepted"
        d.checks.append(ch)
    if cfg.index:
        _index_rule(d.checks, cfg.index, f.strings, index)
    if cfg.name_share and not go_file:                  # a Go file's strings are not separated: no share exists
        _name_share_rule(d.checks, cfg.name_share, f.strings, index)
    accepted = [ch for ch in d.checks if ch.status == "accepted"]
    if go_file and accepted:
        # A Go binary links every dependency in statically, so their strings are all present; only the
        # module the build path names can be the producer. Accepted others are reported, not named.
        own = [ch for ch in accepted if ch.candidate.rule == "go-path"]
        if not own:
            d.abstain_b = "go-dependency-only"
            d.unconfirmed = [ch.candidate.source for ch in accepted]
            d.residue = None
            return d
        deps = [ch.candidate.source for ch in accepted if ch.candidate.rule != "go-path"]
        accepted = own
    else:
        deps = []
    if cfg.exclude and accepted:
        out = hosts.excluded(f.exports, f.imports)
        kept = [ch for ch in accepted if ch.candidate.source not in out]
        if not kept:
            d.abstain_b = "host-excluded"
            d.unconfirmed = [ch.candidate.source for ch in accepted]
            d.residue = 1.0
            return d
        held = [ch.candidate.source for ch in accepted if ch.candidate.source in out]
        accepted = kept
    else:
        held = []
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
        d.unconfirmed = [ch.candidate.source for ch in accepted if ch is not best] + held + deps
        if isinstance(best.v, HashedV):
            d.residue = suffix_residue(target, lambda s: s in removed or s in best.v)
        else:
            d.residue = None if go_file else target.residue(set(best.v) | removed)
    else:
        statuses = {ch.status for ch in d.checks}
        d.abstain_b = "not-corroborated" if "not-corroborated" in statuses else sorted(statuses)[0]
        d.residue = 1.0
    return d


def identify(data: bytes, cfg: Config, sources: Sources, literals_for: Callable[[str], set[bytes]],
             df: Mapping[bytes, int], generic: Mapping[str, int], path: str | None = None,
             go_literals_for: Callable[[str], set[bytes]] | None = None,
             go_bg: GoBackground | None = None, index=None) -> Decision:
    f = facts(data, path, with_exports="loader" in cfg.proposers or cfg.exclude,
              with_go="go" in cfg.proposers)
    if f is None:
        return Decision([], None, None, abstain_a="not-elf", abstain_b="not-elf")
    return decide(f, cfg, sources, literals_for, df, generic, go_literals_for, go_bg, index)
