"""v3 self-names: the name a loadable module must export for its language runtime.

| export / SONAME                         | runtime                | Debian naming (convention)         |
|-----------------------------------------|------------------------|------------------------------------|
| `R_init_<pkg>`                          | R package .so          | r-cran-<pkg>, r-bioc-<pkg>         |
| `PyInit_<mod>` (not `_`-prefixed)       | CPython extension      | python-<mod>, python3-<mod>, <mod> |
| `Init_<name>`                           | Ruby C extension       | ruby-<name>                        |
| `boot_<A>__<B>`                         | Perl XS module A::B    | lib<a>-<b>-perl                    |
| SONAME `libHS<pkg>-<ver>-<hash>-ghc<v>` | GHC shared library     | haskell-<pkg>                      |

The exports are fixed by each runtime's loader (upstream conventions); the package names are
Debian's naming policy for language packages, a convention like `soname_tokens`. All tokens still
go through `Sources.map_token` and corroboration. `.dynsym` needs a section table; a file without
one keeps only the DT_SONAME path.
"""
from __future__ import annotations

import re
import struct

from . import elfread

SHT_DYNSYM = 11
STB_GLOBAL, STB_WEAK = 1, 2
MAX_SYMS = 1 << 16
MAX_NAME = 256

_EXPORTS = (
    ("r", re.compile(r"^R_init_([A-Za-z][A-Za-z0-9.]*)$")),
    ("python", re.compile(r"^PyInit_([A-Za-z_][A-Za-z0-9_]*)$")),
    ("ruby", re.compile(r"^Init_([A-Za-z_][A-Za-z0-9_]*)$")),
    ("perl", re.compile(r"^boot_([A-Za-z_][A-Za-z0-9_]*)$")),
)
_GHC = re.compile(r"^libHS(.+?)-[0-9][0-9.]*(?:-[A-Za-z0-9]+)?-ghc[0-9.]+\.so$")


def exports(data: bytes) -> list[str]:
    """Names of defined global/weak symbols in `.dynsym` (bounded, never raises)."""
    return _dynsyms(data, defined=True)


def imports(data: bytes) -> list[str]:
    """Names of undefined global/weak symbols in `.dynsym` (what the file needs from elsewhere)."""
    return _dynsyms(data, defined=False)


def _dynsyms(data: bytes, defined: bool) -> list[str]:
    try:
        elf = elfread.parse(data)
    except elfread.ElfError:
        return []
    dynsym = next((s for s in elf.sections if s.type == SHT_DYNSYM), None)
    dynstr = next((s for s in elf.sections if s.name == ".dynstr"), None)
    if dynsym is None or dynstr is None:
        return []
    e = "<" if elf.little else ">"
    if elf.bits == 64:
        fmt, size = e + "IBBHQQ", 24
    else:
        fmt, size = e + "IIIBBH", 16
    out = []
    for i in range(1, min(dynsym.size // size, MAX_SYMS)):
        off = dynsym.offset + i * size
        if off + size > len(data):
            break
        r = struct.unpack_from(fmt, data, off)
        if elf.bits == 64:
            name, info, shndx = r[0], r[1], r[3]
        else:
            name, info, shndx = r[0], r[3], r[5]
        if (shndx != 0) != defined or (info >> 4) not in (STB_GLOBAL, STB_WEAK) or name >= dynstr.size or not name:
            continue
        start = dynstr.offset + name
        end = data.find(b"\0", start, min(len(data), dynstr.offset + dynstr.size, start + MAX_NAME + 1))
        if end > start:
            raw = data[start:end]
            if all(0x21 <= c <= 0x7e for c in raw):
                out.append(raw.decode("ascii"))
    return out


def loader_tokens(syms: list[str], so: str | None) -> list[tuple[str, str]]:
    """(kind, token) pairs, in a fixed order, from runtime-mandated exports and a GHC SONAME."""
    out: list[tuple[str, str]] = []
    for kind, pat in _EXPORTS:
        for s in sorted(syms):
            m = pat.match(s)
            if not m:
                continue
            n = m.group(1)
            if kind == "r":
                low = n.lower()
                out += [(kind, f"r-cran-{low}"), (kind, f"r-bioc-{low}")]
            elif kind == "python":
                if n.startswith("_"):          # private extension module (`_openssl`): not a distribution name
                    continue
                low = n.lower()
                for f in dict.fromkeys((low, low.replace("_", "-"))):
                    if f:
                        out += [(kind, f"python-{f}"), (kind, f"python3-{f}"), (kind, f)]
            elif kind == "ruby":
                out.append((kind, f"ruby-{n.lower()}"))
            elif kind == "perl":
                parts = [p for p in n.split("__") if p]
                if parts:
                    out.append((kind, "lib" + "-".join(p.lower() for p in parts) + "-perl"))
    if so:
        m = _GHC.match(so)
        if m:
            out.append(("haskell", "haskell-" + m.group(1).lower()))
    seen, res = set(), []
    for kt in out:
        if kt[1] not in seen:
            seen.add(kt[1])
            res.append(kt)
    return res
