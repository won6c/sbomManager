"""Open-world identification v2: tiered name proposals and the top-1 tie rule.

v1 (`propose.py`, `corroborate.decide`) is unchanged and stays runnable. The decision flow itself now
lives in `core.py`; the functions here are the names presence3 measured and map a `Settings` onto
`core.Config` (same decisions row by row: evaluations/openworld_regression.py).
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

from .corroborate import Decision, Params
from .debian import Sources
from .propose import fired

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


def to_config(s: Settings):
    """The `core.Config` this engine-2 setting stands for."""
    from .core import Config
    return Config(s.params, s.G, s.N, ("soname", "rules", "words") + (("path",) if s.path else ()), s.tie)


def propose2(strings: Mapping[bytes, int], sources: Sources, so: str | None,
             generic: Mapping[str, int], s: Settings,
             path: str | None = None) -> tuple[list[Candidate2], set[bytes], bool]:
    """(ranked candidates, strings removed from corroboration, whether anything was proposed)."""
    from .core import Facts, propose
    return propose(Facts(strings, so, (), path), sources, generic, to_config(s))


def decide2(strings: Mapping[bytes, int], so: str | None, sources: Sources,
            literals_for: Callable[[str], set[bytes]], df: Mapping[bytes, int],
            generic: Mapping[str, int], s: Settings, path: str | None = None) -> Decision:
    from .core import Facts, decide
    return decide(Facts(strings, so, (), path), to_config(s), sources, literals_for, df, generic)


def identify_bytes_v2(data: bytes, sources: Sources, literals_for: Callable[[str], set[bytes]],
                      df: Mapping[bytes, int], generic: Mapping[str, int], s: Settings,
                      path: str | None = None) -> Decision:
    from .core import identify
    return identify(data, to_config(s), sources, literals_for, df, generic, path)
