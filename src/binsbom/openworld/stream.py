"""Streaming readers for `.deb` (ar) and tarballs. Nothing is written to disk.

A member is handed to the caller as bytes, after the per-member and total caps.
Paths inside the archive are never used to open or create files, so path
traversal does not apply; they are only compared as strings.
"""
from __future__ import annotations

import io
import tarfile
import time
from collections.abc import Callable, Iterator
from typing import BinaryIO

from . import spec


class CapExceeded(Exception):
    pass


class UnsupportedFormat(Exception):
    pass


class _Limited(io.RawIOBase):
    """Exactly `size` bytes of `f`, then EOF; the rest of the member is skipped on close."""

    def __init__(self, f: BinaryIO, size: int):
        self.f, self.left = f, size

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        if self.left <= 0:
            return 0
        chunk = self.f.read(min(len(b), self.left))
        if not chunk:
            raise EOFError("archive truncated")
        b[:len(chunk)] = chunk
        self.left -= len(chunk)
        return len(chunk)

    def drain(self) -> None:
        while self.left > 0:
            chunk = self.f.read(min(self.left, 1 << 20))
            if not chunk:
                raise EOFError("archive truncated")
            self.left -= len(chunk)


def ar_members(f: BinaryIO) -> Iterator[tuple[str, BinaryIO]]:
    """(name, stream) for each member of a System V / GNU ar archive (the `.deb` container)."""
    if f.read(8) != b"!<arch>\n":
        raise UnsupportedFormat("not an ar archive")
    while True:
        hdr = f.read(60)
        if not hdr:
            return
        if len(hdr) != 60 or hdr[58:60] != b"`\n":
            raise UnsupportedFormat("bad ar member header")
        name = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
        try:
            size = int(hdr[48:58].decode("ascii").strip())
        except ValueError:
            raise UnsupportedFormat("bad ar member size") from None
        member = _Limited(f, size)
        yield name, io.BufferedReader(member)
        member.drain()
        if size % 2:
            f.read(1)


def deb_data(f: BinaryIO) -> BinaryIO:
    """The `data.tar.*` stream of a `.deb`. Raises UnsupportedFormat for zstd or a missing member."""
    for name, stream in ar_members(f):
        if name.startswith("data.tar"):
            if name.endswith(".zst"):
                raise UnsupportedFormat("data.tar.zst")
            return stream
    raise UnsupportedFormat("no data.tar member")


def tar_files(f: BinaryIO, want: Callable[[str], bool], *,
              max_members: int = spec.MAX_MEMBERS,
              max_member: int = spec.MAX_MEMBER_BYTES,
              max_total: int = spec.MAX_TOTAL_BYTES,
              max_seconds: float = spec.MAX_ARCHIVE_SECONDS,
              clock: Callable[[], float] = time.monotonic) -> Iterator[tuple[str, bytes]]:
    """(path, bytes) of every *regular file* whose path `want` accepts. Symlinks, hardlinks,
    devices are skipped. Compression (gz/bz2/xz/none) is detected; members are read in order."""
    start = clock()
    total = members = 0
    try:
        tar = tarfile.open(fileobj=f, mode="r|*")
    except tarfile.ReadError as e:
        raise UnsupportedFormat(str(e)) from None
    with tar:
        for m in tar:
            members += 1
            if members > max_members:
                raise CapExceeded(f"more than {max_members} members")
            if clock() - start > max_seconds:
                raise CapExceeded(f"over {max_seconds}s")
            if not m.isreg():
                continue
            path = m.name[2:] if m.name.startswith("./") else m.name
            if not want(path):
                continue
            if m.size > max_member:
                raise CapExceeded(f"{path}: {m.size} bytes")
            total += m.size
            if total > max_total:
                raise CapExceeded(f"over {max_total} bytes in total")
            data = tar.extractfile(m).read()
            yield path, data
