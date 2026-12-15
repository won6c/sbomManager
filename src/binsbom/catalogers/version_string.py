"""Version strings in any ELF (Syft: binary-classifier-cataloger).

Syft gates each classifier on a file name (an "openssl" regex only runs on
files named openssl), so a library inside an arbitrary program is never
looked for. Here every classifier runs on every ELF. Without that gate a
string alone is weak evidence (another program can quote it), so a
string-only finding is reported at low confidence.
"""
from __future__ import annotations

import json
import re
from importlib import resources

from ..model import Evidence, Package
from ..versions import key

NAME = "version-string-cataloger"
STRING_ONLY_CONFIDENCE = 0.3


def classifiers() -> list[dict]:
    data = resources.files(__package__.rsplit(".", 1)[0]).joinpath("data")
    out = []
    for f in data.iterdir():
        d = json.loads(f.read_text())
        if f.name.endswith("_cves.json") and d.get("banner"):
            out.append({"name": d["library"], "regex": d["banner"], "cpe_prefix": d["cpe_prefix"]})
        elif f.name == "classifiers.json":
            out.extend(d["classifiers"])
    for c in out:
        c["rx"] = re.compile(c["regex"].encode())
    return out


def find(raw: bytes, cls=None):
    """name -> (sorted versions, first offset, cpe_prefix)"""
    out = {}
    for c in cls or classifiers():
        hits = [(m.group(1).decode(), m.start()) for m in c["rx"].finditer(raw)]
        if hits:
            out[c["name"]] = (sorted({v for v, _ in hits}, key=key), hits[0][1], c["cpe_prefix"])
    return out


def catalog(resolver):
    cls = classifiers()
    pkgs = []
    for f in resolver.elf_files():
        for name, (versions, offset, cpe) in find(f.read(), cls).items():
            pkgs.append(Package(
                name=name, versions=versions, location=str(f.location),
                purl=f"pkg:generic/{name}" + (f"@{versions[0]}" if len(versions) == 1 else ""),
                cpe=f"{cpe}:{versions[0]}:*:*:*:*:*:*:*" if len(versions) == 1 else None,
                evidence=[Evidence(NAME, "binary-analysis", STRING_ONLY_CONFIDENCE,
                                   f"version string at 0x{offset:x}", offset)]))
    return pkgs, []
