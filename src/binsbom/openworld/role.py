"""Engine 6: what engine 5's name claims about the file (evaluations/presence8/PLAN.md).

A name that explains at least BUILT_FROM_SHARE of the file's telling strings (strindex.share) is what the file is built
from. Below that the claim is weaker: the file contains code of it, as when a library is linked into another program.
The name is the same either way. A Go file is named by its build path, and its strings are not separated: `built-from`.
"""
from __future__ import annotations

from fractions import Fraction

from .core import Facts
from .corroborate import Decision

BUILT_FROM, CONTAINS = "built-from", "contains"
BUILT_FROM_SHARE = Fraction(1, 5)


def role(f: Facts, d: Decision, index) -> tuple[str | None, Fraction | None]:
    """(role, share) of the decision's name; (None, None) when it has none."""
    if d.top_b is None:
        return None, None
    if f.blob:
        return BUILT_FROM, None
    share = index.share(f.strings, d.top_b)
    return (BUILT_FROM if share >= BUILT_FROM_SHARE else CONTAINS), share
