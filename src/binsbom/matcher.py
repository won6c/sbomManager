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


def _key_offset(anchor: bytes) -> int:
    """Where in the anchor to take the key: the window with the most distinct byte values, the earliest of equals.
    Its first bytes are a poor key: many anchors open with zeros (some with hundreds) or with the same function
    prologue, and such a key makes every zero run and every function of a file a candidate."""
    best, at = 0, 0
    for k in range(len(anchor) - KEY + 1):
        distinct = len(set(anchor[k:k + KEY]))
        if distinct > best:
            best, at = distinct, k
            if best == KEY:
                break
    return at


class Index:
    """Multi-pattern index over one key per anchor. Built once per DB and reused
    for every file: Aho-Corasick finds all candidate positions in one pass in
    C; each candidate is then verified against the full masked pattern."""

    def __init__(self, entries: list[tuple[Pattern, dict]]):
        groups: dict[bytes, list] = {}
        for n, (pat, entry) in enumerate(entries):
            a_off, anchor = pat.anchor()
            k = _key_offset(anchor)
            groups.setdefault(anchor[k:k + KEY], []).append((n, pat, entry, a_off, anchor, k))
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

    def find(self, blob: bytes, max_per_pattern: int = 16) -> list[tuple[Pattern, dict, int]]:
        """(pattern, entry, offset) for every occurrence of every pattern (the first `max_per_pattern` of each), by
        anchor position, then in entry order: callers break ties by order.
        Identical code can be linked more than once (e.g. two functions that
        compile to the same bytes), so every occurrence is reported."""
        seen: dict[int, int] = {}    # entry number -> hits; one pattern's candidates arrive in position order
        hits = []
        for pos, cands in self._candidates(blob):
            for n, pat, entry, a_off, anchor, k in cands:
                i = pos - k
                if i < 0 or seen.get(n, 0) >= max_per_pattern:
                    continue
                if blob.startswith(anchor, i) and pat.matches_at(blob, i - a_off):
                    seen[n] = seen.get(n, 0) + 1
                    hits.append((i, n, pat, entry, i - a_off))
        hits.sort(key=lambda h: h[:2])
        return [h[2:] for h in hits]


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
    return funcs.find(executable_bytes(raw)), data.find(raw)


def find(blob: bytes, entries: list[tuple[Pattern, dict]]):
    """One-off search (no caching): (pattern, entry, offset)."""
    return Index(entries).find(blob)
