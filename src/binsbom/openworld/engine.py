"""Glue: upstream literals from a signed snapshot, eligible ELF files of a `.deb`, one decision per file."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from . import elfread, lexer, spec, stream
from .corroborate import Decision, Params, Unavailable, decide
from .debian import Sources
from .fetch import Archive, FetchError
from .strings import strings_of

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
    frozen Sources index, fetched, verified, streamed, then deleted. Results are memoised."""

    def __init__(self, archive: Archive, sources: Sources, keep: bool = False):
        self.archive, self.sources, self.keep = archive, sources, keep
        self.memo: dict[str, set[bytes] | Unavailable] = {}
        self.log: list[tuple[str, str, str]] = []     # (source, version, outcome)

    def __call__(self, source: str) -> set[bytes]:
        if source not in self.memo:
            self.memo[source] = self._load(source)
        got = self.memo[source]
        if isinstance(got, Unavailable):
            raise got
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
                lits |= source_literals(p)
            except stream.CapExceeded as e:
                self.log.append((source, orig.version, "cap-exceeded"))
                return Unavailable("cap-exceeded", str(e))
            except (stream.UnsupportedFormat, EOFError, OSError) as e:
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
