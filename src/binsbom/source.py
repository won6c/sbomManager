"""Sources and the file resolver (Syft: syft/source + file.Resolver).

A source is a file, a directory (an unpacked firmware rootfs), or a tar
archive of one. Tar members are read in memory and never extracted, so a
hostile archive cannot write outside anything.
"""
from __future__ import annotations

import hashlib
import os
import posixpath
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

MAX_FILE = 256 * 1024 * 1024
ELF_MAGIC = b"\x7fELF"


@dataclass(frozen=True)
class Location:
    path: str            # path inside the source, always starting with "/"

    def __str__(self) -> str:
        return self.path


@dataclass
class FileRef:
    location: Location
    size: int
    _read: Callable[[], bytes]
    _digest: str | None = None
    _head: bytes | None = None

    def read(self) -> bytes:
        return self._read()

    @property
    def is_elf(self) -> bool:
        if self._head is None:
            self._head = self.read()[:4]
        return self._head == ELF_MAGIC

    @property
    def sha256(self) -> str:
        if self._digest is None:
            self._digest = hashlib.sha256(self.read()).hexdigest()
        return self._digest


class Resolver:
    """All regular files of a source, looked up by path or basename.

    Use it as a context manager: a tar source keeps its archive open for reads until then."""

    def __init__(self, files: list[FileRef], description: str, links: dict[str, str] | None = None,
                 close: Callable[[], None] = lambda: None):
        self.close = close
        self.files = files
        self.description = description
        self.links = links or {}            # symlink path -> target as stored (absolute or relative)
        self._by_path = {f.location.path: f for f in files}

    def __enter__(self) -> Resolver:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def __iter__(self) -> Iterator[FileRef]:
        return iter(self.files)

    def elf_files(self) -> Iterator[FileRef]:
        return (f for f in self.files if f.is_elf)

    def by_path(self, path: str) -> FileRef | None:
        return self._by_path.get(path)

    def by_basename(self, name: str) -> list[FileRef]:
        return [f for f in self.files if f.location.path.rsplit("/", 1)[-1] == name]

    def resolve(self, path: str, max_hops: int = 40, follow_last: bool = True) -> str | None:
        """Follow symlinks inside the source, component by component (e.g. /bin -> usr/bin on a
        merged-/usr system). Returns the path of a regular file, or None. Never leaves the source.
        follow_last=False: when the last component is itself a symlink, return that link's path."""
        parts = [p for p in path.split("/") if p and p != "."]
        done: list[str] = []
        hops = 0
        while parts:
            name = parts.pop(0)
            if name == "..":
                if done:
                    done.pop()
                continue
            cur = "/" + "/".join(done + [name])
            target = self.links.get(cur)
            if target is not None and not parts and not follow_last:
                return cur
            if target is None:
                done.append(name)
                continue
            hops += 1
            if hops > max_hops:
                return None
            if target.startswith("/"):
                done = []
            parts = [p for p in target.split("/") if p and p != "."] + parts
        full = "/" + "/".join(done)
        return full if full in self._by_path else None


def _disk_file(real: Path, inside: str) -> FileRef:
    return FileRef(Location(inside), real.stat().st_size, lambda: real.read_bytes())


def _tar_path(name: str) -> str:
    """Member name -> path inside the source. '..' cannot climb above the root."""
    return posixpath.normpath("/" + name.lstrip("/"))


def _hardlink_size(tf: tarfile.TarFile, m: tarfile.TarInfo) -> int | None:
    """Size of the file a hard link points to; None if the link leads to no file content."""
    try:
        f = tf.extractfile(m)
    except (KeyError, RecursionError):      # the target is missing, or links form a loop
        return None
    return None if f is None else f.seek(0, os.SEEK_END)


def open_source(spec: str, hardlinks: bool = False) -> Resolver:
    """'dir:PATH', 'file:PATH', 'tar:PATH', or a bare path (type inferred).
    hardlinks=True also lists tar hard-link members as files (package checks need every listed path;
    off by default so that existing scans see the same file set as before)."""
    kind, _, path = spec.partition(":") if spec.split(":", 1)[0] in ("dir", "file", "tar") \
        else ("", "", spec)
    p = Path(path)
    if not kind:
        kind = "dir" if p.is_dir() else "tar" if tarfile.is_tarfile(p) else "file"
    if kind == "file":
        return Resolver([_disk_file(p, "/" + p.name)], f"file:{p.name}")
    if kind == "dir":
        files, links = [], {}
        for root, dirs, names in os.walk(p):
            for n in names + [d for d in dirs if (Path(root) / d).is_symlink()]:
                real = Path(root) / n
                st = real.lstat()
                inside = "/" + str(real.relative_to(p))
                if stat.S_ISLNK(st.st_mode):
                    links[inside] = os.readlink(real)
                elif stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE:
                    files.append(_disk_file(real, inside))
        files.sort(key=lambda f: f.location.path)
        return Resolver(files, f"dir:{p.name}", links)
    if kind == "tar":
        tf = tarfile.open(p)
        files, links = [], {}
        for m in tf.getmembers():
            inside = _tar_path(m.name)
            if m.issym():
                links[inside] = m.linkname
                continue
            size = m.size if m.isreg() else _hardlink_size(tf, m) if hardlinks and m.islnk() else None
            if size is not None and size <= MAX_FILE:
                files.append(FileRef(Location(inside), size, lambda m=m: tf.extractfile(m).read()))
        files.sort(key=lambda f: f.location.path)
        return Resolver(files, f"tar:{p.name}", links, tf.close)
    raise ValueError(f"unknown source type {kind}")
