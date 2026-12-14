"""Sources and the file resolver (Syft: syft/source + file.Resolver).

A source is a file, a directory (an unpacked firmware rootfs), or a tar
archive of one. Tar members are read in memory and never extracted, so a
hostile archive cannot write outside anything.
"""
from __future__ import annotations

import hashlib
import os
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
    """All regular files of a source, looked up by path or basename."""

    def __init__(self, files: list[FileRef], description: str):
        self.files = files
        self.description = description
        self._by_path = {f.location.path: f for f in files}

    def __iter__(self) -> Iterator[FileRef]:
        return iter(self.files)

    def elf_files(self) -> Iterator[FileRef]:
        return (f for f in self.files if f.is_elf)

    def by_path(self, path: str) -> FileRef | None:
        return self._by_path.get(path)

    def by_basename(self, name: str) -> list[FileRef]:
        return [f for f in self.files if f.location.path.rsplit("/", 1)[-1] == name]


def _disk_file(real: Path, inside: str) -> FileRef:
    return FileRef(Location(inside), real.stat().st_size, lambda: real.read_bytes())


def open_source(spec: str) -> Resolver:
    """'dir:PATH', 'file:PATH', 'tar:PATH', or a bare path (type inferred)."""
    kind, _, path = spec.partition(":") if spec.split(":", 1)[0] in ("dir", "file", "tar") \
        else ("", "", spec)
    p = Path(path)
    if not kind:
        kind = "dir" if p.is_dir() else "tar" if tarfile.is_tarfile(p) else "file"
    if kind == "file":
        return Resolver([_disk_file(p, "/" + p.name)], f"file:{p.name}")
    if kind == "dir":
        files = []
        for root, _, names in os.walk(p):
            for n in names:
                real = Path(root) / n
                st = real.lstat()
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE:
                    files.append(_disk_file(real, "/" + str(real.relative_to(p))))
        files.sort(key=lambda f: f.location.path)
        return Resolver(files, f"dir:{p.name}")
    if kind == "tar":
        tf = tarfile.open(p)
        files = []
        for m in tf.getmembers():
            if m.isreg() and m.size <= MAX_FILE:
                inside = "/" + m.name.lstrip("./").lstrip("/")
                files.append(FileRef(Location(inside), m.size,
                                     (lambda m=m: tf.extractfile(m).read())))
        files.sort(key=lambda f: f.location.path)
        return Resolver(files, f"tar:{p.name}")
    raise ValueError(f"unknown source type {kind}")
