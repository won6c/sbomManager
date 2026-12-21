"""Non-overlapping corroboration (plan §2.2 step 2) and the decision for one file.

For a candidate source package with upstream literals L:
  V = L - {s : df(s) > D} - (every string a proposal rule matched)
        - (every string containing the candidate's token or source name, case-insensitive)
  accepted  <=>  |V ∩ target strings| >= k  and  sum over that set of 1/max(df(s),1) >= theta
The sum is an exact Fraction, so ties do not depend on float rounding.

(a) proposal only: top-1 = the first ranked candidate.
(b) proposal + corroboration: top-1 = the accepted candidate with the largest sum,
    ties broken by proposal rank. Only the top-1 is a component; any other accepted
    candidate is reported as `unconfirmed candidate`.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from fractions import Fraction

from .propose import Candidate, propose
from .debian import Sources
from .strings import Index


def df_key(s: bytes) -> bytes:
    """Background tables store only this 8-byte digest of a string."""
    return hashlib.sha256(s).digest()[:8]


@dataclass(frozen=True)
class Params:
    D: int
    k: int
    theta: Fraction


@dataclass
class Check:
    candidate: Candidate
    status: str                          # accepted | not-corroborated | <failure class>
    matched: tuple[bytes, ...] = ()
    weight: Fraction = Fraction(0)
    v: frozenset[bytes] = frozenset()    # the candidate's V (for the residue only)


@dataclass
class Decision:
    candidates: list[Candidate]
    top_a: str | None
    top_b: str | None
    checks: list[Check] = field(default_factory=list)
    abstain_a: str | None = None
    abstain_b: str | None = None
    unconfirmed: list[str] = field(default_factory=list)
    residue: float | None = None

    @property
    def evidence(self) -> tuple[bytes, ...]:
        for c in self.checks:
            if c.candidate.source == self.top_b:
                return c.matched
        return ()


class Unavailable(Exception):
    """Raised by a literal provider; `.reason` is a failure class from spec.FAILURES."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason


def corroborate(c: Candidate, literals: set[bytes], target: Index, proposed: set[bytes],
                df: Mapping[bytes, int], p: Params) -> Check:
    needles = {c.token.lower().encode(), c.source.lower().encode()}
    v = frozenset(s for s in literals
                  if s not in proposed
                  and not any(n in s.lower() for n in needles)
                  and df.get(df_key(s), 0) <= p.D)
    matched = sorted(v & target.full)
    weight = sum((Fraction(1, max(df.get(df_key(s), 0), 1)) for s in matched), Fraction(0))
    ok = len(matched) >= p.k and weight >= p.theta
    return Check(c, "accepted" if ok else "not-corroborated", tuple(matched), weight, v)


def decide(strings: dict[bytes, int], sources: Sources,
           literals_for: Callable[[str], set[bytes]],
           df: Mapping[bytes, int], p: Params) -> Decision:
    """`literals_for(source)` returns that source's upstream literals or raises Unavailable."""
    target = Index(strings)
    if not strings:
        return Decision([], None, None, abstain_a="no-strings", abstain_b="no-strings")
    cands, proposed = propose(strings, sources)
    if not cands:
        reason = "unmapped" if proposed else "no-proposal"
        return Decision([], None, None, abstain_a=reason, abstain_b=reason, residue=1.0)
    d = Decision(cands, cands[0].source, None)
    for c in cands:
        try:
            lits = literals_for(c.source)
        except Unavailable as e:
            d.checks.append(Check(c, e.reason))
            continue
        d.checks.append(corroborate(c, lits, target, proposed, df, p))
    accepted = [ch for ch in d.checks if ch.status == "accepted"]
    if accepted:
        rank = {c.source: i for i, c in enumerate(cands)}
        best = max(accepted, key=lambda ch: (ch.weight, -rank[ch.candidate.source]))
        d.top_b = best.candidate.source
        d.unconfirmed = [ch.candidate.source for ch in accepted if ch is not best]
        d.residue = target.residue(set(best.v) | proposed)
    else:
        statuses = {ch.status for ch in d.checks}
        d.abstain_b = "not-corroborated" if "not-corroborated" in statuses else sorted(statuses)[0]
        d.residue = 1.0
    return d
