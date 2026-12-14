"""Find fingerprinted functions inside a (possibly stripped) ELF executable."""
from __future__ import annotations

import io

from elftools.elf.elffile import ELFFile

from .fingerprint import Pattern


def executable_bytes(raw: bytes) -> bytes:
    """Concatenated executable PT_LOAD segments; needs no section headers."""
    elf = ELFFile(io.BytesIO(raw))
    chunks = [seg.data() for seg in elf.iter_segments()
              if seg["p_type"] == "PT_LOAD" and seg["p_flags"] & 0x1]
    return b"\x00" * 16 + (b"\x00" * 16).join(chunks)


KEY = 12  # every anchor is at least this long (fingerprint.MIN_ANCHOR)


class Index:
    """Multi-pattern index over anchor prefixes. Built once per DB and reused
    for every file: Aho-Corasick finds all candidate positions in one pass in
    C; each candidate is then verified against the full masked pattern."""

    def __init__(self, entries: list[tuple[Pattern, dict]]):
        groups: dict[bytes, list] = {}
        for pat, entry in entries:
            a_off, anchor = pat.anchor()
            groups.setdefault(anchor[:KEY], []).append((pat, entry, a_off, anchor))
        self._groups = groups
        try:
            import ahocorasick
        except ImportError:          # pure-Python fallback, same results
            self._ac = None
            return
        ac = ahocorasick.Automaton()
        for k, cands in groups.items():
            ac.add_word(k.decode("latin-1"), cands)
        if groups:
            ac.make_automaton()
            self._ac = ac
        else:
            self._ac = None

    def _candidates(self, blob: bytes):
        if self._ac is not None:
            for end, cands in self._ac.iter(blob.decode("latin-1")):
                yield end - KEY + 1, cands
        elif self._groups:
            get = self._groups.get
            for i in range(len(blob) - KEY + 1):
                cands = get(blob[i:i + KEY])
                if cands:
                    yield i, cands

    def find(self, blob: bytes, max_per_pattern: int = 16):
        """(pattern, entry, offset) for every occurrence of every pattern.
        Identical code can be linked more than once (e.g. two functions that
        compile to the same bytes), so every occurrence is reported."""
        seen: dict[int, int] = {}
        for i, cands in self._candidates(blob):
            for pat, entry, a_off, anchor in cands:
                if seen.get(id(pat), 0) >= max_per_pattern:
                    continue
                if blob.startswith(anchor, i) and pat.matches_at(blob, i - a_off):
                    seen[id(pat)] = seen.get(id(pat), 0) + 1
                    yield pat, entry, i - a_off


_CACHE: dict[int, tuple] = {}


def _indexes(entries):
    """(entries, func index, data index), cached per DB list object."""
    hit = _CACHE.get(id(entries))
    if hit is None or hit[0] is not entries:
        hit = (entries,
               Index([(p, e) for p, e in entries if p.kind == "func"]),
               Index([(p, e) for p, e in entries if p.kind == "data"]))
        _CACHE[id(entries)] = hit
    return hit


def scan(raw: bytes, entries: list[tuple[Pattern, dict]]):
    """Function patterns are searched in executable segments, data tables in
    the whole file (read-only data may sit in any segment)."""
    _, funcs, data = _indexes(entries)
    return list(funcs.find(executable_bytes(raw))), list(data.find(raw))


def find(blob: bytes, entries: list[tuple[Pattern, dict]]):
    """One-off search (no caching): (pattern, entry, offset)."""
    yield from Index(entries).find(blob)
