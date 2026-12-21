"""The name a shared library gives itself: DT_SONAME, read from the dynamic table.

Works with or without a section table (sstripped files keep PT_DYNAMIC). Bounds-checked; any
inconsistency means "no name", never an exception. Only DT_SONAME is used: DT_NEEDED names
the libraries a file depends on, i.e. other producers, and `.gnu_debuglink` in Debian is a
build-id path, not a name.
"""
from __future__ import annotations

import re
import struct

from . import elfread

DT_NULL, DT_STRTAB, DT_STRSZ, DT_SONAME = 0, 5, 10, 14
SHT_DYNAMIC, PT_LOAD, PT_DYNAMIC = 6, 1, 2
MAX_DYN_ENTRIES = 4096
MAX_NAME = 256


def _phdrs(data: bytes, elf: elfread.Elf) -> list[tuple[int, int, int, int]]:
    """(type, offset, vaddr, filesz) of every program header inside the file."""
    e = "<" if elf.little else ">"
    if elf.bits == 32:
        phoff, = struct.unpack_from(e + "I", data, 28)
        phentsize, phnum = struct.unpack_from(e + "HH", data, 42)
        fmt = e + "IIIIIIII"
    else:
        phoff, = struct.unpack_from(e + "Q", data, 32)
        phentsize, phnum = struct.unpack_from(e + "HH", data, 54)
        fmt = e + "IIQQQQQQ"
    out = []
    size = struct.calcsize(fmt)
    for i in range(min(phnum, elfread.MAX_SEGMENTS)):
        off = phoff + i * phentsize
        if not phoff or phentsize < size or off + size > len(data):
            break
        r = struct.unpack_from(fmt, data, off)
        if elf.bits == 32:
            typ, poff, vaddr, _pa, filesz = r[:5]
        else:
            typ, _fl, poff, vaddr, _pa, filesz = r[:6]
        if poff + filesz <= len(data):
            out.append((typ, poff, vaddr, filesz))
    return out


def _vaddr_to_offset(phdrs, vaddr: int) -> int | None:
    for typ, off, va, filesz in phdrs:
        if typ == PT_LOAD and va <= vaddr < va + filesz:
            return off + (vaddr - va)
    return None


def soname(data: bytes) -> str | None:
    try:
        elf = elfread.parse(data)
    except elfread.ElfError:
        return None
    try:
        phdrs = _phdrs(data, elf)
    except struct.error:
        phdrs = []
    dyn = next(((s.offset, s.size) for s in elf.sections if s.type == SHT_DYNAMIC), None)
    if dyn is None:
        dyn = next(((off, filesz) for typ, off, _va, filesz in phdrs if typ == PT_DYNAMIC), None)
    if dyn is None:
        return None
    e = "<" if elf.little else ">"
    fmt = e + ("qQ" if elf.bits == 64 else "iI")
    esz = struct.calcsize(fmt)
    tags: dict[int, int] = {}
    start, size = dyn
    for i in range(min(size // esz, MAX_DYN_ENTRIES)):
        off = start + i * esz
        if off + esz > len(data):
            break
        tag, val = struct.unpack_from(fmt, data, off)
        if tag == DT_NULL:
            break
        tags.setdefault(tag, val)
    if DT_SONAME not in tags:
        return None
    dynstr = next((s for s in elf.sections if s.name == ".dynstr"), None)
    if dynstr is not None:
        base, limit = dynstr.offset, dynstr.size
    elif DT_STRTAB in tags:
        base = _vaddr_to_offset(phdrs, tags[DT_STRTAB])
        limit = tags.get(DT_STRSZ, MAX_NAME + tags[DT_SONAME] + 1)
        if base is None:
            return None
    else:
        return None
    pos = tags[DT_SONAME]
    if pos >= limit or base + pos >= len(data):
        return None
    end = data.find(b"\0", base + pos, min(len(data), base + limit, base + pos + MAX_NAME + 1))
    if end < 0:
        return None
    raw = data[base + pos:end]
    if not raw or any(c < 0x21 or c > 0x7e for c in raw):
        return None
    return raw.decode("ascii")


_SONAME = re.compile(r"^(lib)?([A-Za-z0-9_+.]+?)(?:-([0-9][0-9.]*))?\.so(?:\.([0-9]+))?(?:\.[0-9.]+)?$")


def soname_tokens(name: str) -> list[str]:
    """Candidate package names for a SONAME, by the Debian convention for shared-library
    packages (policy 8.1: `libfoo.so.N` ships in `libfooN`, or `libfoo-N` when the name ends
    in a digit). A convention, not a derivation: the tokens still go through the Sources map
    and corroboration."""
    m = _SONAME.match(name)
    if not m:
        return []
    lib, stem, ver, major = m.groups()
    full = (lib or "") + stem
    out = [f"{full}-{ver}-{major}", f"{full}{ver}-{major}"] if ver and major else []
    for v in (major, ver):
        if v:
            out += [f"{full}{v}", f"{full}-{v}"]
    out += [full, stem] if lib else [full]
    seen, res = set(), []
    for t in out:
        t = t.lower()
        if t not in seen:
            seen.add(t)
            res.append(t)
    return res
