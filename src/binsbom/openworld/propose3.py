"""Open-world identification v3: loader self-names, a wider literal provider, ratio/veto top-1.

Adds to v2 (`propose2`, unchanged):
- tier-1 candidates from runtime-mandated exports and GHC SONAMEs (`selfname2.loader_tokens`),
  ranked before DT_SONAME tokens;
- `tie = ratio`: among accepted candidates, the largest |matched| / |V| (the share of the
  candidate's distinctive literals present), then weight, then rank;
- `veto`: when a tier-1 candidate exists and none is accepted, abstain (`self-name-rejected`)
  rather than report a lower-tier name — the file declared what it is;
- `UpstreamLiterals3`: v1's provider with `lexer3` (adds .xs, Cython, Haskell), own cache dir.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

from . import elfread, stream
from .corroborate import Check, Decision, Unavailable, corroborate
from .debian import Sources
from .engine import UpstreamLiterals
from .fetch import FetchError
from .lexer3 import source_literals3
from .propose2 import Candidate2, Settings, propose2
from .selfname import soname
from .selfname2 import exports, loader_tokens
from .strings import Index, strings_of

TIES3 = ("weight", "tier", "ratio")


@dataclass(frozen=True)
class Settings3:
    base: Settings                 # v2 settings (params, G, N); its tie is ignored
    tie: str = "weight"
    veto: bool = False


def propose3(strings: Mapping[bytes, int], sources: Sources, so: str | None, syms: list[str],
             generic: Mapping[str, int], s: Settings3, path: str | None = None):
    wide = Settings(s.base.params, s.base.G, 10 ** 6, s.base.tie, s.base.path)
    cands, removed, proposed_any = propose2(strings, sources, so, generic, wide, path)
    best = {c.source: c for c in cands}
    for i, (kind, tok) in enumerate(loader_tokens(syms, so)):
        proposed_any = True
        for src in sources.map_token(tok):
            c = Candidate2(src, f"loader-{kind}", 1, (-1, i), tok, None)
            old = best.get(src)
            if old is None or c.key < old.key:
                best[src] = c
    ranked = sorted(best.values(), key=lambda c: c.key)[:s.base.N]
    return ranked, removed, proposed_any


def _ratio(ch: Check) -> Fraction:
    return Fraction(len(ch.matched), max(len(ch.v), 1))


def decide3(strings: Mapping[bytes, int], so: str | None, syms: list[str], sources: Sources,
            literals_for: Callable[[str], set[bytes]], df: Mapping[bytes, int],
            generic: Mapping[str, int], s: Settings3, path: str | None = None) -> Decision:
    target = Index(dict(strings))
    cands, removed, proposed_any = propose3(strings, sources, so, syms, generic, s, path)
    if not cands:
        if not strings and not so and not syms:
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
        d.checks.append(corroborate(c, lits, target, removed, df, s.base.params))
    accepted = [ch for ch in d.checks if ch.status == "accepted"]
    has_self = any(c.tier == 1 and c.rule.startswith("loader-") for c in cands)
    if s.veto and has_self and not any(ch.candidate.rule.startswith("loader-") for ch in accepted):
        d.abstain_b = "self-name-rejected"
        d.residue = 1.0
        return d
    if accepted:
        rank = {c.source: i for i, c in enumerate(cands)}
        if s.tie == "tier":
            best = min(accepted, key=lambda ch: (ch.candidate.tier, -ch.weight, rank[ch.candidate.source]))
        elif s.tie == "ratio":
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


def identify_bytes_v3(data: bytes, sources: Sources, literals_for: Callable[[str], set[bytes]],
                      df: Mapping[bytes, int], generic: Mapping[str, int], s: Settings3,
                      path: str | None = None) -> Decision:
    try:
        elf = elfread.parse(data)
    except elfread.ElfError:
        return Decision([], None, None, abstain_a="not-elf", abstain_b="not-elf")
    return decide3(strings_of(data, elf), soname(data), exports(data), sources, literals_for, df,
                   generic, s, path)


class UpstreamLiterals3(UpstreamLiterals):
    """v1's provider (fetch, verify, stream, cache) reading the v3 source languages."""

    def _load(self, source: str):
        orig = self.sources.orig(source)
        if orig is None:
            self.log.append((source, "", "no-orig"))
            return Unavailable("no-orig", source)
        lits: set[bytes] = set()
        for sha, _size, name in orig.files:
            try:
                p = self.archive.pool_file(f"{orig.directory}/{name}", sha)
            except FetchError as e:
                self.log.append((source, orig.version, e.reason))
                return Unavailable(e.reason, str(e))
            try:
                lits |= source_literals3(p)
            except stream.CapExceeded as e:
                self.log.append((source, orig.version, "cap-exceeded"))
                return Unavailable("cap-exceeded", str(e))
            except (stream.UnsupportedFormat, EOFError, OSError) as e:
                self.log.append((source, orig.version, "unsupported-format"))
                return Unavailable("unsupported-format", str(e))
            finally:
                if not self.keep:
                    Path(p).unlink(missing_ok=True)
        self.log.append((source, orig.version, "ok"))
        return lits
