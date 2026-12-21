"""Minimal ELF reader for the open-world path: section and segment tables only.

Any class (32/64), any byte order, any machine. Strings and banners do not depend
on the instruction set, so nothing here rejects an architecture; the machine is
only named. Every offset read from the file is bounds-checked: a truncated or
corrupt table raises ElfError (the caller records an abstain), a single section
that points outside the file is dropped.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

MACHINES = {3: "i386", 8: "mips", 40: "arm", 62: "x86_64", 183: "aarch64"}

SHT_NOBITS = 8
SHF_ALLOC = 0x2
PT_LOAD = 1
PF_X = 0x1
SHN_XINDEX = 0xFFFF
MAX_SECTIONS = 1 << 16
MAX_SEGMENTS = 1 << 12


class ElfError(ValueError):
    pass


@dataclass(frozen=True)
class Section:
    name: str
    type: int
    flags: int
    offset: int
    size: int


@dataclass(frozen=True)
class Segment:
    type: int
    flags: int
    offset: int
    filesz: int


@dataclass(frozen=True)
class Elf:
    bits: int
    little: bool
    machine: int
    sections: tuple[Section, ...]
    segments: tuple[Segment, ...]

    @property
    def machine_name(self) -> str:
        return MACHINES.get(self.machine, f"em_{self.machine}")


def is_elf(data: bytes) -> bool:
    return data[:4] == b"\x7fELF"


def _unpack(fmt: str, data: bytes, off: int):
    size = struct.calcsize(fmt)
    if off < 0 or off + size > len(data):
        raise ElfError(f"read past end at {off:#x}")
    return struct.unpack_from(fmt, data, off)


def parse(data: bytes) -> Elf:
    if not is_elf(data):
        raise ElfError("not an ELF file")
    if len(data) < 16:
        raise ElfError("truncated identification")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2):
        raise ElfError(f"bad class {ei_class}")
    if ei_data not in (1, 2):
        raise ElfError(f"bad byte order {ei_data}")
    bits = 32 if ei_class == 1 else 64
    e = "<" if ei_data == 1 else ">"
    if bits == 32:
        (_t, machine, _v, _entry, phoff, shoff, _f, _eh, phentsize, phnum,
         shentsize, shnum, shstrndx) = _unpack(e + "HHIIIIIHHHHHH", data, 16)
        sh_fmt, sh_min = e + "IIIIIIIIII", 40
        ph_fmt, ph_min = e + "IIIIIIII", 32
    else:
        (_t, machine, _v, _entry, phoff, shoff, _f, _eh, phentsize, phnum,
         shentsize, shnum, shstrndx) = _unpack(e + "HHIQQQIHHHHHH", data, 16)
        sh_fmt, sh_min = e + "IIQQQQIIQQ", 64
        ph_fmt, ph_min = e + "IIQQQQQQ", 56

    sections: list[Section] = []
    if shoff:
        if shentsize < sh_min:
            raise ElfError(f"section entry size {shentsize} < {sh_min}")
        raw = []
        first = _unpack(sh_fmt, data, shoff)
        if shnum == 0:                      # extended numbering: count in section 0's sh_size
            shnum = first[5]
        if shstrndx == SHN_XINDEX:          # extended index: in section 0's sh_link
            shstrndx = first[6]
        if shnum > MAX_SECTIONS:
            raise ElfError(f"{shnum} sections")
        for i in range(shnum):
            raw.append(_unpack(sh_fmt, data, shoff + i * shentsize))
        strtab = b""
        if 0 < shstrndx < len(raw):
            s = raw[shstrndx]
            off, size = s[4], s[5]
            if s[1] != SHT_NOBITS and off + size <= len(data):
                strtab = data[off:off + size]
        for r in raw[1:]:
            name_off, typ, flags, _addr, off, size = r[:6]
            name = ""
            if name_off < len(strtab):
                end = strtab.find(b"\0", name_off)
                name = strtab[name_off:end if end >= 0 else len(strtab)].decode("latin-1")
            if typ != SHT_NOBITS and off + size > len(data):
                continue                    # points outside the file: dropped
            sections.append(Section(name, typ, flags, off, size))

    segments: list[Segment] = []
    if phoff:
        if phentsize < ph_min:
            raise ElfError(f"program header size {phentsize} < {ph_min}")
        if phnum > MAX_SEGMENTS:
            raise ElfError(f"{phnum} segments")
        for i in range(phnum):
            r = _unpack(ph_fmt, data, phoff + i * phentsize)
            if bits == 32:
                typ, off, _va, _pa, filesz, _mem, flags, _al = r
            else:
                typ, flags, off, _va, _pa, filesz, _mem, _al = r
            if off + filesz > len(data):
                continue
            segments.append(Segment(typ, flags, off, filesz))
    return Elf(bits, e == "<", machine, tuple(sections), tuple(segments))


def string_ranges(elf: Elf) -> list[tuple[int, int]]:
    """File ranges that hold constant strings: `.rodata*` and `.data.rel.ro*` sections;
    when the file has no section table, every non-executable PT_LOAD segment."""
    if elf.sections:
        return [(s.offset, s.offset + s.size) for s in elf.sections
                if s.type != SHT_NOBITS and s.size
                and (s.name.startswith(".rodata") or s.name.startswith(".data.rel.ro"))]
    return [(p.offset, p.offset + p.filesz) for p in elf.segments
            if p.type == PT_LOAD and not p.flags & PF_X and p.filesz]
