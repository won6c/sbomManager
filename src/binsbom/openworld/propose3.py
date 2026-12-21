"""Open-world identification v3: loader self-names, a wider literal provider, ratio/veto top-1.

Adds to v2 (`propose2`, unchanged):
- tier-1 candidates from runtime-mandated exports and GHC SONAMEs (`selfname2.loader_tokens`),
  ranked before DT_SONAME tokens;
- `tie = ratio`: among accepted candidates, the largest |matched| / |V| (the share of the
  candidate's distinctive literals present), then weight, then rank;
- `veto`: when a tier-1 candidate exists and none is accepted, abstain (`self-name-rejected`)
  rather than report a lower-tier name — the file declared what it is;
- `UpstreamLiterals3`: v1's provider with `lexer3` (adds .xs, Cython, Haskell), own cache dir.
The decision flow lives in `core.py`; the functions here are the names presence4 measured.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from . import stream
from .corroborate import Decision, Unavailable
from .debian import Sources
from .engine import UpstreamLiterals
from .fetch import FetchError
from .lexer3 import source_literals3
from .propose2 import Settings

TIES3 = ("weight", "tier", "ratio")


@dataclass(frozen=True)
class Settings3:
    base: Settings                 # v2 settings (params, G, N); its tie is ignored
    tie: str = "weight"
    veto: bool = False


def to_config(s: Settings3):
    """The `core.Config` this engine-3 setting stands for (the base setting's tie is not used)."""
    from .core import Config
    base = ("soname", "rules", "words") + (("path",) if s.base.path else ())
    return Config(s.base.params, s.base.G, s.base.N, base + ("loader",), s.tie, s.veto)


def propose3(strings: Mapping[bytes, int], sources: Sources, so: str | None, syms: list[str],
             generic: Mapping[str, int], s: Settings3, path: str | None = None):
    from .core import Facts, propose
    return propose(Facts(strings, so, tuple(syms), path), sources, generic, to_config(s))


def decide3(strings: Mapping[bytes, int], so: str | None, syms: list[str], sources: Sources,
            literals_for: Callable[[str], set[bytes]], df: Mapping[bytes, int],
            generic: Mapping[str, int], s: Settings3, path: str | None = None) -> Decision:
    from .core import Facts, decide
    return decide(Facts(strings, so, tuple(syms), path), to_config(s), sources, literals_for, df, generic)


def identify_bytes_v3(data: bytes, sources: Sources, literals_for: Callable[[str], set[bytes]],
                      df: Mapping[bytes, int], generic: Mapping[str, int], s: Settings3,
                      path: str | None = None) -> Decision:
    from .core import identify
    return identify(data, to_config(s), sources, literals_for, df, generic, path)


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
