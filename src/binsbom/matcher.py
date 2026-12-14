"""Find fingerprinted functions inside a (possibly stripped) ELF executable."""
from __future__ import annotations

from elftools.elf.elffile import ELFFile

from .fingerprint import Pattern


def executable_bytes(path: str) -> bytes:
    """Concatenated executable PT_LOAD segments; needs no section headers."""
    with open(path, "rb") as f:
        elf = ELFFile(f)
        chunks = []
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_flags"] & 0x1:
                chunks.append(seg.data())
    return b"\x00" * 16 + (b"\x00" * 16).join(chunks)


def scan(path: str, entries: list[tuple[Pattern, dict]]):
    """Function patterns are searched in executable segments, data tables in
    the whole file (read-only data may sit in any segment)."""
    code = executable_bytes(path)
    raw = open(path, "rb").read()
    funcs = [(p, e) for p, e in entries if p.kind == "func"]
    data = [(p, e) for p, e in entries if p.kind == "data"]
    return list(find(code, funcs)), list(find(raw, data))


def find(blob: bytes, entries: list[tuple[Pattern, dict]], max_hits: int = 64):
    """Yield (pattern, entry) for every pattern that occurs in blob."""
    for pat, entry in entries:
        a_off, anchor = pat.anchor()
        pos, hits = blob.find(anchor), 0
        while pos != -1 and hits < max_hits:
            if pat.matches_at(blob, pos - a_off):
                yield pat, entry
                break
            pos, hits = blob.find(anchor, pos + 1), hits + 1
