"""ELF package notes (.note.package, FDO packaging metadata spec): the same
data Syft's elf-binary-package-cataloger reads. A build that embeds this note
declares its own name and version, so this is the highest-confidence source."""
from __future__ import annotations

import io
import json
import struct

from elftools.elf.elffile import ELFFile

from ..model import Evidence, Package

NAME = "elf-package-note-cataloger"
FDO_OWNER, FDO_TYPE = b"FDO\x00", 0xCAFE1A7E


def _notes(data: bytes):
    pos = 0
    while pos + 12 <= len(data):
        namesz, descsz, ntype = struct.unpack_from("<III", data, pos)
        pos += 12
        name = data[pos:pos + namesz]; pos += (namesz + 3) & ~3
        desc = data[pos:pos + descsz]; pos += (descsz + 3) & ~3
        yield name, ntype, desc


def catalog(resolver):
    pkgs = []
    for f in resolver.elf_files():
        try:
            sec = ELFFile(io.BytesIO(f.read())).get_section_by_name(".note.package")
        except Exception:
            continue
        if sec is None:
            continue
        for owner, ntype, desc in _notes(sec.data()):
            if owner != FDO_OWNER or ntype != FDO_TYPE:
                continue
            try:
                meta = json.loads(desc.rstrip(b"\x00"))
            except ValueError:
                continue
            if not meta.get("name"):
                continue
            ver = meta.get("version")
            ptype = meta.get("type", "generic")
            pkgs.append(Package(
                name=meta["name"], versions=[ver] if ver else [], location=str(f.location),
                kind="application", purl=f"pkg:{ptype}/{meta['name']}" + (f"@{ver}" if ver else ""),
                cpe=meta.get("osCpe"),
                evidence=[Evidence(NAME, "manifest-analysis", 1.0, ".note.package (FDO)")],
                metadata={"note": meta}))
    return pkgs, []
