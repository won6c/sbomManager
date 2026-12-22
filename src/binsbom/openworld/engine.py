"""Glue: upstream literals from a signed snapshot, eligible ELF files of a `.deb`, one decision per file."""
from __future__ import annotations

import lzma
import tarfile
import zlib
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from . import elfread, lexer, spec, stream
from .corroborate import Decision, Params, Unavailable, decide
from .debian import Sources
from .fetch import Archive, FetchError
from .strings import strings_of

_FAILED = b"\x01"           # cache marker for an Unavailable outcome
ELF_DIRS = ("usr/bin/", "usr/sbin/", "usr/lib/", "bin/", "sbin/", "lib/")


def eligible_path(path: str) -> bool:
    """Plan §3.2: regular files under the binary/library directories, not debug files."""
    return path.startswith(ELF_DIRS) and not path.startswith("usr/lib/debug/")


def deb_elves(deb: Path) -> Iterator[tuple[str, bytes]]:
    """(path, bytes) of every eligible ELF in a `.deb` (regular files only, ELF magic)."""
    with open(deb, "rb") as f:
        for path, data in stream.tar_files(stream.deb_data(f), eligible_path):
            if elfread.is_elf(data):
                yield path, data


def source_literals(tarball: Path) -> set[bytes]:
    out: set[bytes] = set()
    with open(tarball, "rb") as f:
        for _path, data in stream.tar_files(
                f, lambda p: p.endswith(spec.SOURCE_SUFFIXES), max_member=spec.MAX_SOURCE_FILE_BYTES):
            out |= lexer.literals(lexer.source_text(data))
    return out


class UpstreamLiterals:
    """`literals_for(source)` for `decide`: the `.orig` tarball(s) of the highest version in the
    frozen Sources index, fetched, verified, streamed, then deleted. Results are memoised:
    the last `keep_in_memory` sets in memory, every set on disk under `cache_dir` if given
    (a deterministic function of the verified tarball, so reuse changes nothing).
    Subclasses change only `read`, the tarball -> literals function."""

    read = staticmethod(source_literals)

    def __init__(self, archive: Archive, sources: Sources, keep: bool = False,
                 cache_dir: Path | None = None, keep_in_memory: int = 8):
        self.archive, self.sources, self.keep = archive, sources, keep
        self.cache_dir, self.keep_in_memory = cache_dir, keep_in_memory
        self.memo: OrderedDict[str, set[bytes] | Unavailable] = OrderedDict()
        self.log: list[tuple[str, str, str]] = []     # (source, version, outcome)
        if cache_dir:
            cache_dir.mkdir(parents=True, exist_ok=True)

    def __call__(self, source: str) -> set[bytes]:
        if source in self.memo:
            self.memo.move_to_end(source)
        else:
            self.memo[source] = self._cached(source)
            while len(self.memo) > self.keep_in_memory:
                self.memo.popitem(last=False)
        got = self.memo[source]
        if isinstance(got, Unavailable):
            raise got
        return got

    def _cached(self, source: str) -> set[bytes] | Unavailable:
        if not self.cache_dir:
            return self._load(source)
        p = self.cache_dir / (source + ".lits")
        if p.exists():
            raw = zlib.decompress(p.read_bytes())
            if raw.startswith(_FAILED):                # never a literal's first byte: not printable
                reason, _, detail = raw[1:].decode().partition("\n")
                return Unavailable(reason, detail)
            return set(raw.split(b"\0")) - {b""}
        got = self._load(source)
        blob = (_FAILED + f"{got.reason}\n{got}".encode()) if isinstance(got, Unavailable) \
            else b"\0".join(sorted(got))
        if not (isinstance(got, Unavailable) and got.reason == "download-failed"):   # transient: not cached
            p.write_bytes(zlib.compress(blob, 6))
        return got

    def _load(self, source: str) -> set[bytes] | Unavailable:
        orig = self.sources.orig(source)
        if orig is None:
            self.log.append((source, "", "no-orig"))
            return Unavailable("no-orig", source)
        lits: set[bytes] = set()
        for sha, _size, name in orig.files:
            try:
                p = self.archive.pool_file(f"{orig.directory}/{name}", sha)
            except FetchError as e:
                self.log.append((source, orig.version, e.reason))
                return Unavailable(e.reason, str(e))
            try:
                lits |= self.read(p)
            except stream.CapExceeded as e:
                self.log.append((source, orig.version, "cap-exceeded"))
                return Unavailable("cap-exceeded", str(e))
            except (stream.UnsupportedFormat, EOFError, OSError, AttributeError, ValueError,
                    zlib.error, lzma.LZMAError, tarfile.TarError) as e:      # damaged or odd archives
                self.log.append((source, orig.version, "unsupported-format"))
                return Unavailable("unsupported-format", str(e))
            finally:
                if not self.keep:
                    p.unlink(missing_ok=True)
        self.log.append((source, orig.version, "ok"))
        return lits


def identify_bytes(data: bytes, sources: Sources, literals_for: Callable[[str], set[bytes]],
                   df: Mapping[bytes, int], params: Params) -> Decision:
    try:
        elf = elfread.parse(data)
    except elfread.ElfError:
        return Decision([], None, None, abstain_a="not-elf", abstain_b="not-elf")
    return decide(strings_of(data, elf), sources, literals_for, df, params)
