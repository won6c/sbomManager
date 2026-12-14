"""Function fingerprints taken from relocatable objects (.o inside .a).

A function's bytes in the final binary equal its bytes in the object file,
except where the linker patched a relocation. Those positions are masked; the
rest must match exactly.
"""
from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

# x86_64 relocation type -> (bytes before the offset, bytes from the offset)
# that the linker may rewrite. GOTPCRELX-style relocations can be relaxed,
# which also rewrites the opcode (and REX prefix) in front of the field.
_X86_64_MASK = {
    1: (0, 8),    # R_X86_64_64
    24: (0, 8),   # R_X86_64_PC64
    9: (2, 4),    # R_X86_64_GOTPCREL
    41: (2, 4),   # R_X86_64_GOTPCRELX
    42: (3, 4),   # R_X86_64_REX_GOTPCRELX
    22: (3, 4),   # R_X86_64_GOTTPOFF
}
_DEFAULT_MASK = (0, 4)

MIN_FIXED_BYTES = 24   # functions with less fixed content collide too easily
MIN_ANCHOR = 12        # longest unmasked run used to find candidates fast
# Read-only data tables are compiler-independent, so they still match when the
# target was built with a toolchain the DB has never seen. They are larger to
# keep generic tables (e.g. a lone CRC table) from deciding anything alone.
MIN_SMALL_FIXED = 1   # below the identification threshold: used only to explain gaps
MIN_DATA_FIXED = 32
MIN_DATA_ANCHOR = 16


@dataclass(frozen=True)
class Pattern:
    name: str
    code: bytes      # masked positions zeroed
    mask: bytes      # 1 = must match, 0 = wildcard
    kind: str = "func"   # "func" (code bytes) | "data" (read-only table)
    refs: tuple[str, ...] = ()  # func only: digests of the tables it references

    @property
    def digest(self) -> str:
        return hashlib.sha1(self.kind.encode() + self.code + b"|" + self.mask).hexdigest()

    @property
    def fixed(self) -> int:
        return sum(self.mask)

    def anchor(self) -> tuple[int, bytes]:
        best_start, best_len, start = 0, 0, None
        for i, m in enumerate(self.mask + b"\x00"):
            if m and start is None:
                start = i
            elif not m and start is not None:
                if i - start > best_len:
                    best_start, best_len = start, i - start
                start = None
        return best_start, self.code[best_start:best_start + best_len]

    def matches_at(self, blob: bytes, pos: int) -> bool:
        if pos < 0 or pos + len(self.code) > len(blob):
            return False
        window = blob[pos:pos + len(self.code)]
        for b, c, m in zip(window, self.code, self.mask):
            if m and b != c:
                return False
        return True


def read_ar(data: bytes) -> list[tuple[str, bytes]]:
    """Members of a System V / GNU ar archive."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    pos, members, names = 8, [], b""
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].decode().strip()
        size = int(hdr[48:58].decode().strip())
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name == "//":
            names = body
            continue
        if name in ("/", "/SYM64/"):
            continue
        if name.startswith("/") and name[1:].isdigit():
            off = int(name[1:])
            name = names[off:names.index(b"/\n", off)].decode()
        members.append((name.rstrip("/"), body))
    return members


def _masked(sec_data: bytes, start: int, size: int, relocs) -> tuple[bytes, bytes]:
    code = bytearray(sec_data[start:start + size])
    mask = bytearray(b"\x01" * size)
    for r in relocs:
        before, width = _X86_64_MASK.get(r["r_info_type"], _DEFAULT_MASK)
        lo = r["r_offset"] - before - start
        for i in range(max(lo, 0), min(lo + before + width, size)):
            code[i], mask[i] = 0, 0
    return bytes(code), bytes(mask)


def patterns_from_object(data: bytes) -> list[Pattern]:
    elf = ELFFile(io.BytesIO(data))
    if elf["e_machine"] != "EM_X86_64":
        raise ValueError(f"unsupported machine {elf['e_machine']}")
    relocs: dict[int, list] = {}
    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection):
            relocs.setdefault(sec["sh_info"], []).extend(sec.iter_relocations())
    symtab = elf.get_section_by_name(".symtab")
    funcs, tables = [], {}          # tables: symbol index -> Pattern
    for idx, sym in enumerate(symtab.iter_symbols()):
        kind = {"STT_FUNC": "func", "STT_OBJECT": "data"}.get(sym["st_info"]["type"])
        shndx = sym["st_shndx"]
        if kind is None or sym["st_size"] == 0 or not isinstance(shndx, int):
            continue
        sec = elf.get_section(shndx)
        if kind == "data" and (sec["sh_type"] == "SHT_NOBITS" or sec["sh_flags"] & 0x1):
            continue  # only initialised, read-only data (SHF_WRITE = 0x1)
        code, mask = _masked(sec.data(), sym["st_value"], sym["st_size"], relocs.get(shndx, []))
        p = Pattern(sym.name, code, mask, kind)
        min_fixed, min_anchor = ((MIN_FIXED_BYTES, MIN_ANCHOR) if kind == "func"
                                 else (MIN_DATA_FIXED, MIN_DATA_ANCHOR))
        if p.fixed >= min_fixed and len(p.anchor()[1]) >= min_anchor:
            if kind == "data":
                tables[idx] = (sym, p)
            else:
                funcs.append((sym, p))
        elif kind == "func" and p.fixed >= MIN_SMALL_FIXED:
            funcs.append((sym, Pattern(p.name, p.code, p.mask, "small")))

    def table_of(r):
        """The table a relocation points at, by symbol or by section+addend."""
        if r["r_info_sym"] in tables:
            return tables[r["r_info_sym"]][1]
        target = symtab.get_symbol(r["r_info_sym"])
        if target["st_info"]["type"] != "STT_SECTION":
            return None
        in_sec = [(s, p) for s, p in tables.values() if s["st_shndx"] == target["st_shndx"]]
        for bias in (0, 4):
            off = r["r_addend"] + bias
            for s, p in in_sec:
                if s["st_value"] <= off < s["st_value"] + s["st_size"]:
                    return p
        return None

    out = [p for _, p in tables.values()]
    for sym, p in funcs:
        if p.kind == "small":
            out.append(p)
            continue
        start, end = sym["st_value"], sym["st_value"] + sym["st_size"]
        refs = {t.digest for r in relocs.get(sym["st_shndx"], [])
                if start <= r["r_offset"] < end and (t := table_of(r)) is not None}
        out.append(Pattern(p.name, p.code, p.mask, "func", tuple(sorted(refs))))
    return out


def function_names(path: str) -> set[str]:
    """Every defined function symbol in an archive, fingerprintable or not."""
    names = set()
    for _, member in read_ar(open(path, "rb").read()):
        if member[:4] != b"\x7fELF":
            continue
        symtab = ELFFile(io.BytesIO(member)).get_section_by_name(".symtab")
        names |= {s.name for s in symtab.iter_symbols()
                  if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int)}
    return names


def patterns_from_archive(path: str) -> list[tuple[str, Pattern]]:
    """(object file name, pattern) for every usable function and table."""
    data = open(path, "rb").read()
    out = []
    for name, member in read_ar(data):
        if member[:4] == b"\x7fELF":
            out.extend((name, p) for p in patterns_from_object(member))
    return out
