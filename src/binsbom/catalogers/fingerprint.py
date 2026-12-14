"""Statically linked libraries recognised from code and read-only tables,
with no symbols and no strings (no Syft equivalent)."""
from __future__ import annotations

from ..identify import identify_bytes
from ..model import Evidence, Package

NAME = "fingerprint-cataloger"
CONFIDENCE = {"fingerprint": 0.95, "data": 0.7}


def catalog(resolver, entries):
    if not entries:
        return [], []
    pkgs = []
    for f in resolver.elf_files():
        for ident in identify_bytes(f.read(), entries):
            if ident.method == "string":
                continue          # banners are the version-string cataloger's job
            detail = (f"{len(ident.matched)} functions matched, build profile {ident.profile}"
                      if ident.method == "fingerprint" else "read-only tables matched (toolchain unknown)")
            pkgs.append(Package(
                name=ident.library, versions=ident.versions, location=str(f.location),
                purl=f"pkg:generic/{ident.library}",
                evidence=[Evidence(NAME, "binary-analysis", CONFIDENCE[ident.method], detail)],
                metadata={"identification": ident}))
    return pkgs, []
