"""Dynamic linkage (Syft: executable cataloger's imported libraries).

DT_NEEDED entries become dependency relationships to the shared object in
the same source, found by name under the usual library directories."""
from __future__ import annotations

import io

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

from ..model import Relationship

NAME = "elf-dependency-cataloger"
LIB_DIRS = ("/lib/", "/usr/lib/", "/lib64/", "/usr/lib64/", "/usr/local/lib/")


def linkage(raw: bytes) -> tuple[str, list[str]]:
    elf = ELFFile(io.BytesIO(raw))
    needed = []
    for sec in elf.iter_sections():
        if isinstance(sec, DynamicSection):
            needed += [t.needed for t in sec.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
    interp = any(s["p_type"] == "PT_INTERP" for s in elf.iter_segments())
    return ("dynamic" if needed or interp else "static"), needed


def catalog(resolver):
    rels, info = [], {}
    for f in resolver.elf_files():
        try:
            kind, needed = linkage(f.read())
        except Exception:
            continue
        info[str(f.location)] = {"linkage": kind, "needed": needed}
        for soname in needed:
            targets = [t for t in resolver.by_basename(soname)
                       if any(t.location.path.startswith(d) for d in LIB_DIRS)]
            for t in targets[:1]:
                rels.append(Relationship(str(t.location), str(f.location), "dependency-of"))
    return info, rels
