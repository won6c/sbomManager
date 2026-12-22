"""v4 Go: the build path a Go binary records, and corroboration by substring (presence5 PLAN §2.1).

- `buildinfo_path(data)`: the `path` line of `.go.buildinfo` (Go >= 1.18 inline format, magic
  `\\xff Go buildinf:`). Debian builds in GOPATH mode, so the module list is empty but `path` is set.
- `go_tokens(path)`: last element; the element before `cmd`; `golang-<host>-<p1>-...-<pj>` for
  j = all..2 and `golang-<p1>-<p2>` (Debian's Go naming, a convention like `soname_tokens`).
- `go_literals(src)`: interpreted `"..."` (all Go escapes) and raw backquoted strings of a `.go`
  file; rune literals and comments skipped. Kept when normalised and >= `GO_MIN_LEN` bytes.
- Go stores string bytes packed, without terminators: a literal is present when it is a substring
  of the file's `.rodata*`/`.data.rel.ro*` bytes (`search_space`). Background frequency comes from a
  set of other Go binaries (`GoBackground`), not from the C df table.
"""
from __future__ import annotations

import lzma
import re
from collections.abc import Iterable
from pathlib import Path

from . import elfread, spec, stream
from .engine import UpstreamLiterals
from .strings import normalise

MAGIC = b"\xff Go buildinf:"
_SENTINEL = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
GO_MIN_LEN = 10
_SKIP_DIRS = ("vendor/", "third_party/", "testdata/")
_HOSTS = {"github.com": "github", "gitlab.com": "gitlab", "golang.org": "golang"}


def is_go(data: bytes) -> bool:
    return MAGIC in data


def buildinfo_path(data: bytes) -> str | None:
    k = data.find(MAGIC)
    if k < 0:
        return None
    win = data[k:k + 8192]
    j = win.find(_SENTINEL)                   # module info is framed by these 16 bytes (runtime/debug)
    if j < 0:
        return None
    m = re.match(rb"path\t([\x21-\x7e]+)\n", win[j + 16:])
    return m.group(1).decode("ascii") if m else None


def go_tokens(path: str) -> list[str]:
    parts = [p for p in path.strip("/").split("/") if p]
    if not parts:
        return []
    out = [parts[-1]]
    if "cmd" in parts[1:]:
        out.append(parts[parts.index("cmd", 1) - 1])
    if "." in parts[0] and len(parts) >= 2:
        host = _HOSTS.get(parts[0], parts[0].split(".")[0])
        for j in range(len(parts), 1, -1):
            out.append(("golang-" + host + "-" + "-".join(parts[1:j])).lower())
        out.append(("golang-" + "-".join(parts[1:3])).lower())
    seen, res = set(), []
    for t in out:
        t = t.replace(".", "-").replace("_", "-") if t.startswith("golang-") else t
        if t not in seen:
            seen.add(t)
            res.append(t)
    return res


# --- Go lexer ------------------------------------------------------------------------------

_SIMPLE = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, "\\": 92, "'": 39, '"': 34}


def _interp(src: str, i: int) -> tuple[bytes | None, int]:
    """Body of a "..." starting after the quote -> (bytes, index after the closing quote)."""
    out, n = bytearray(), len(src)
    while i < n:
        c = src[i]
        if c == '"':
            return bytes(out), i + 1
        if c == "\n":
            return None, i
        if c != "\\":
            out += c.encode("utf-8", "surrogateescape")
            i += 1
            continue
        e = src[i + 1:i + 2]
        if e in _SIMPLE:
            out.append(_SIMPLE[e]); i += 2
        elif e == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", src[i + 2:i + 4]):
            out.append(int(src[i + 2:i + 4], 16)); i += 4
        elif e in ("u", "U"):
            w = 4 if e == "u" else 8
            h = src[i + 2:i + 2 + w]
            if not re.fullmatch(r"[0-9a-fA-F]{%d}" % w, h):
                return None, i + 2
            cp = int(h, 16)
            out += chr(cp).encode("utf-8", "surrogateescape") if cp <= 0x10FFFF else b""
            i += 2 + w
        elif re.fullmatch(r"[0-7]{3}", src[i + 1:i + 4]):
            out.append(int(src[i + 1:i + 4], 8) & 0xFF); i += 4
        else:
            return None, i + 2                 # not valid Go
    return None, n


def go_literals(src: str) -> set[bytes]:
    blobs: list[bytes] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i); i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2); i = n if j < 0 else j + 2
        elif c == "`":
            j = src.find("`", i + 1)
            if j < 0:
                break
            blobs.append(src[i + 1:j].replace("\r", "").encode("utf-8", "surrogateescape")); i = j + 1
        elif c == '"':
            b, i = _interp(src, i + 1)
            if b is not None:
                blobs.append(b)
        elif c == "'":
            m = re.match(r"'(\\(?:[abfnrtv\\'\"]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{3})|[^'\\\n]+?)'", src[i:])
            i += len(m.group(0)) if m else 1
        else:
            i += 1
    out = set()
    for b in blobs:
        for piece in b.split(b"\0"):
            s = normalise(piece)
            if s is not None and len(s) >= GO_MIN_LEN:
                out.add(s)
    return out


def _go_member(path: str) -> bool:
    if not path.endswith(".go") or path.endswith("_test.go"):
        return False
    return not any(("/" + d) in "/" + path for d in _SKIP_DIRS)


def source_literals_go(tarball: Path) -> set[bytes]:
    out: set[bytes] = set()
    with open(tarball, "rb") as f:
        for _path, data in stream.tar_files(f, _go_member, max_member=spec.MAX_SOURCE_FILE_BYTES):
            out |= go_literals(data.decode("utf-8", "surrogateescape"))
    return out


class UpstreamLiteralsGo(UpstreamLiterals):
    """v1's provider (fetch, verify, stream, cache) reading `.go` files."""
    read = staticmethod(source_literals_go)


# --- target side -----------------------------------------------------------------------------

def search_space(data: bytes) -> bytes:
    """The string-bearing section bytes, joined by NUL (a literal is printable, so never spans one)."""
    try:
        elf = elfread.parse(data)
    except elfread.ElfError:
        return b""
    return b"\0".join(data[a:b] for a, b in sorted(elfread.string_ranges(elf)))


class GoBackground:
    """df_go(s) = how many background Go binaries contain s (memoised)."""

    def __init__(self, blobs: Iterable[bytes]):
        self.blobs = [b for b in blobs if b]
        self.memo: dict[bytes, int] = {}

    @classmethod
    def load(cls, path: Path) -> "GoBackground":
        """The shipped table (scripts/build_go_background.py)."""
        return cls(lzma.decompress(path.read_bytes()).split(b"\1"))

    def __len__(self) -> int:
        return len(self.blobs)

    def df(self, s: bytes) -> int:
        got = self.memo.get(s)
        if got is None:
            got = self.memo[s] = sum(1 for b in self.blobs if s in b)
        return got
