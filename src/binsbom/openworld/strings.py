"""Constant strings of an ELF file, and how a source literal is matched against them.

Definition (frozen with the plan, §2.1):
- a string is a NUL-terminated run inside a string range (`elfread.string_ranges`)
  whose bytes are all printable (0x20-0x7e or TAB) after removing **one** trailing
  `\\n` (gcc turns `printf("..\\n")` into `puts("..")`, which drops it);
- length >= MIN_LEN after that removal; no other normalisation.

A source literal s **fully matches** when s is one of the file's strings (the bytes
before it are a NUL or the range start, the byte after it is a NUL). It **suffix
matches** when s is a proper suffix of one of the file's strings — what is left
after the linker tail-merges `"bar"` into `"foo bar"`. Only full matches count for
scoring; suffix matches only reduce the residue (reported, never claimed).
"""
from __future__ import annotations

from collections.abc import Iterable

from .elfread import Elf, string_ranges

MIN_LEN = 8
_PRINTABLE = frozenset(range(0x20, 0x7F)) | {0x09}


def normalise(raw: bytes) -> bytes | None:
    """The string a run or a literal stands for, or None when it is not one."""
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if len(raw) < MIN_LEN or not _PRINTABLE.issuperset(raw):
        return None
    return raw


def extract(data: bytes, ranges: Iterable[tuple[int, int]]) -> dict[bytes, int]:
    """Every string in the ranges -> offset of its first occurrence in the file."""
    out: dict[bytes, int] = {}
    for start, end in sorted(ranges):
        pos = start
        while pos < end:
            nul = data.find(b"\0", pos, end)
            if nul < 0:
                break                   # unterminated tail of the range: not a string
            s = normalise(data[pos:nul])
            if s is not None and s not in out:
                out[s] = pos
            pos = nul + 1
    return out


def strings_of(data: bytes, elf: Elf) -> dict[bytes, int]:
    return extract(data, string_ranges(elf))


class Index:
    """The strings of one target file, for full and suffix lookups."""

    def __init__(self, strings: dict[bytes, int]):
        self.offsets = strings
        self.full = frozenset(strings)

    def __len__(self) -> int:
        return len(self.full)

    def total_bytes(self) -> int:
        return sum(map(len, self.full))

    def covered_bytes(self, explained: set[bytes]) -> int:
        """Bytes of the file's strings that `explained` accounts for: all of a string that
        fully matches, else the longest member of `explained` that is a proper suffix of it."""
        lengths = sorted({len(e) for e in explained}, reverse=True)
        total = 0
        for t in self.full:
            if t in explained:
                total += len(t)
                continue
            for n in lengths:
                if n < len(t) and t[-n:] in explained:
                    total += n
                    break
        return total

    def residue(self, explained: set[bytes]) -> float | None:
        """Share of string bytes not accounted for; None when the file has no strings."""
        whole = self.total_bytes()
        if not whole:
            return None
        return 1 - self.covered_bytes(explained) / whole
