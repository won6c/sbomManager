"""Debian archive indexes: deb822 stanzas, the token -> source package map, `.orig` choice.

Mapping rule (plan §2.2 step 1, no hand-written aliases): a token maps to every source
package whose `Package` field, or one of whose `Binary` names, equals the token in lower
case — or equals it with a `lib` prefix added or removed.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass


def stanzas(text: str) -> Iterator[dict[str, str]]:
    """deb822 paragraphs; continuation lines (leading space/tab) are joined with newlines."""
    fields: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if not line.strip():
            if fields:
                yield fields
            fields, key = {}, None
        elif line[0] in " \t":
            if key is not None:
                fields[key] += "\n" + line.strip()
        elif ":" in line:
            key, _, val = line.partition(":")
            key = key.strip()
            fields[key] = val.strip()
    if fields:
        yield fields


def checksums(field: str) -> list[tuple[str, int, str]]:
    """(sha256, size, name) from a Checksums-Sha256 / SHA256 multi-line field."""
    out = []
    for line in field.splitlines():
        parts = line.split()
        if len(parts) == 3:
            out.append((parts[0].lower(), int(parts[1]), parts[2]))
    return out


_ORIG = re.compile(r"\.orig(?:-[A-Za-z0-9-]+)?\.tar\.(?:gz|xz|bz2|lzma)$")


@dataclass(frozen=True)
class Orig:
    source: str
    version: str
    directory: str
    files: tuple[tuple[str, int, str], ...]    # (sha256, size, name)


class NameMap:
    """Lower-case package name -> the sources it belongs to."""

    def __init__(self, by_name: dict[str, set[str]]):
        self.by_name = by_name

    def map_token(self, token: str) -> set[str]:
        t = token.lower()
        forms = {t, "lib" + t}
        if t.startswith("lib") and len(t) > 3:
            forms.add(t[3:])
        out: set[str] = set()
        for f in forms:
            out |= self.by_name.get(f, set())
        return out


class Sources(NameMap):
    """A `Sources` index: every source package, and the token map."""

    def __init__(self, text: str):
        self.entries: dict[str, list[dict[str, str]]] = defaultdict(list)
        names: dict[str, set[str]] = defaultdict(set)
        for st in stanzas(text):
            src = st.get("Package")
            if not src:
                continue
            self.entries[src].append(st)
            names[src.lower()].add(src)
            for b in st.get("Binary", "").replace("\n", " ").split(","):
                b = b.strip()
                if b:
                    names[b.lower()].add(src)
        super().__init__(dict(names))

    def __contains__(self, source: str) -> bool:
        return source in self.entries

    def names(self) -> list[str]:
        return sorted(self.entries)

    def orig(self, source: str) -> Orig | None:
        """Upstream tarball(s) of the highest version (dpkg order) of `source`; None for a
        native package. The target's own records are never consulted."""
        from devsecops.versions import dpkg_compare
        import functools
        cands = self.entries.get(source, [])
        if not cands:
            return None
        best = max(cands, key=functools.cmp_to_key(lambda a, b: dpkg_compare(a["Version"], b["Version"])))
        files = tuple(f for f in checksums(best.get("Checksums-Sha256", "")) if _ORIG.search(f[2]))
        if not files:
            return None
        return Orig(source, best["Version"], best.get("Directory", ""), files)


@dataclass(frozen=True)
class Binary:
    package: str
    version: str
    source: str
    filename: str
    sha256: str
    size: int


def packages(text: str) -> Iterator[Binary]:
    """Binary package stanzas of a `Packages` index. `Source` may carry `(version)`;
    a missing `Source` means the binary's own name."""
    for st in stanzas(text):
        name = st.get("Package")
        if not name or "Filename" not in st:
            continue
        src = st.get("Source", name).split()[0]
        yield Binary(name, st.get("Version", ""), src, st["Filename"], st.get("SHA256", "").lower(),
                     int(st.get("Size", "0") or 0))
