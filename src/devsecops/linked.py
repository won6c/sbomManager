"""Does a file load from outside (DT_NEEDED) a library of the project it was named after?

A program that uses a library carries many of its words: constant names, version macros, the soname. Found by strings alone, the
library looks as if it were in the file. The answer is added to such a name as a property, because it decides what to update: the
library's own package, or the program. The name itself stays. On 1,000 Debian files that earlier rounds had used, 3 `contains`
names had such a library, and 2 of the 3 were right: the file was a program of that same project. A file can also load a library
and still carry its own copy.

Asked only for names on weak evidence: open-world role `contains`, fingerprint-step method `string`.
"""
from __future__ import annotations

from .catalog import apk, dpkg
from .loadpath import GLIBC_DEFAULT, _dyn, _ld_so_conf, _musl_path


class Linker:
    """Resolves DT_NEEDED entries inside one scanned root."""

    def __init__(self, res):
        self.res = res
        self._glibc = None
        self._sources = None

    def _source_of(self, path: str) -> str | None:
        """Source package (dpkg `Source`, apk origin) of the OS package that installed this regular file."""
        if self._sources is None:
            self._sources = {}
            for p in dpkg(self.res) + apk(self.res):
                for f in set(p.files):
                    # as loadpath.by_package: a package that ships only a symlink to a library does not own it
                    at = self.res.resolve(f, follow_last=False)
                    if at and at not in self.res.links:
                        self._sources.setdefault(at, p.source or p.name)
        return self._sources.get(path)

    def needed(self, path: str) -> list[dict]:
        """[{soname, file, source}] of the file at `path`; file and source are None when not found in this root."""
        info = _dyn(self.res.by_path(path).read())
        if not info:
            return []
        musl = _musl_path(self.res, info["interp"]) if info["interp"] else None
        if musl is None and self._glibc is None:
            self._glibc = _ld_so_conf(self.res) + GLIBC_DEFAULT
        origin = path.rsplit("/", 1)[0] or "/"
        own = [d.replace("$ORIGIN", origin).replace("${ORIGIN}", origin) for d in info["runpath"] or info["rpath"] if d]
        out = []
        for name in info["needed"]:
            places = [name] if "/" in name else [f"{d.rstrip('/')}/{name}" for d in own + (self._glibc if musl is None else musl)]
            real = next((r for r in map(self.res.resolve, places) if r), None)
            out.append({"soname": name, "file": real, "source": self._source_of(real) if real else None})
        return out

    def provider(self, path: str, name: str, own_files: tuple[str, ...] = ()) -> str | None:
        """Soname of a needed library that belongs to project `name`: by its file name (`own_files`, prefixes), or because its
        OS package is built from the source package `name`."""
        return next((x["soname"] for x in self.needed(path)
                     if (own_files and x["soname"].rsplit("/", 1)[-1].startswith(own_files)) or x["source"] == name), None)
