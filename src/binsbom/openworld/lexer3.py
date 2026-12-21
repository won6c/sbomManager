"""v3 literal provider: v1's C/C++ lexer plus Perl XS, Cython and Haskell sources.

- `.xs`: C with Perl macros — v1's C lexer as is.
- `.pyx` `.pxi` `.pxd` (Cython): Python literals '…' "…" '''…''' \"\"\"…\"\"\" with b/r/u prefixes
  (any case, any order of r with b/u); f-strings are skipped (their text is formatted at run time);
  adjacent literals are joined, as Python does. `#` comments.
- `.hs` `.lhs` (Haskell; GHC stores string literals NUL-terminated): `"…"` with Haskell escapes
  (`\\123` decimal, `\\x7f`, `\\o17`, `\\^A`, ASCII names `\\NUL`…`\\DEL`, `\\&` empty, string gaps
  `\\  \\`), `--` line comments, nested `{- -}` block comments, character literals `'x'` only after a
  non-identifier character (so `x'` and `foldl'` are names). Literate `.lhs`: only `>` lines.
  `.chs`/`.hsc` (c2hs/hsc2hs inputs) are read the same way. The module name of a `module A.B.C`
  header is kept too: GHC stores every module's name as a string (`Codec.Compression.BZip`).
- Go and Rust are not read: their binaries do not NUL-terminate strings.
Decoded bytes go through the same split-at-NUL and `strings.normalise` as v1.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import lexer, spec, stream
from .strings import normalise

C_SUFFIXES = spec.SOURCE_SUFFIXES + (".xs",)
CYTHON_SUFFIXES = (".pyx", ".pxi", ".pxd")
HASKELL_SUFFIXES = (".hs", ".lhs", ".chs", ".hsc")
SUFFIXES = C_SUFFIXES + CYTHON_SUFFIXES + HASKELL_SUFFIXES


def _pieces(blobs) -> set[bytes]:
    out = set()
    for blob in blobs:
        for piece in blob.split(b"\0"):
            s = normalise(piece)
            if s is not None:
                out.add(s)
    return out


# --- Cython / Python ---------------------------------------------------------------

_PY_PREFIX = re.compile(r"([rRbBuUfF]{0,2})('''|\"\"\"|'|\")")
_PY_SIMPLE = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11, "\\": 92, "'": 39, '"': 34, "0": 0}


def _py_decode(body: str) -> bytes:
    out, i, n = bytearray(), 0, len(body)
    while i < n:
        c = body[i]
        if c != "\\" or i + 1 >= n:
            out += c.encode("utf-8", "surrogateescape")
            i += 1
            continue
        e = body[i + 1]
        if e == "\n":
            i += 2
        elif e == "x" and re.match(r"[0-9a-fA-F]{2}", body[i + 2:i + 4]):
            out.append(int(body[i + 2:i + 4], 16))
            i += 4
        elif e in "01234567":
            m = re.match(r"[0-7]{1,3}", body[i + 1:])
            out.append(int(m.group(0), 8) & 0xFF)
            i += 1 + len(m.group(0))
        elif e in _PY_SIMPLE:
            out.append(_PY_SIMPLE[e])
            i += 2
        else:
            out += ("\\" + e).encode("utf-8", "surrogateescape")
            i += 2
    return bytes(out)


def cython_literals(src: str) -> set[bytes]:
    blobs: list[bytes] = []
    i, n = 0, len(src)
    cur: bytearray | None = None
    while i < n:
        c = src[i]
        if c == "#":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        m = _PY_PREFIX.match(src, i)
        if m and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            prefix, q = m.group(1).lower(), m.group(2)
            if prefix and not set(prefix) <= set("rbuf"):
                i += 1
                continue
            j = m.end()
            end = src.find(q, j) if len(q) == 3 else j
            if len(q) == 1:
                while end < n and src[end] != q and src[end] != "\n":
                    end += 2 if src[end] == "\\" and "r" not in prefix else 1
                if end >= n or src[end] != q:
                    i = j
                    continue
            elif end < 0:
                break
            body = src[j:end]
            i = end + len(q)
            if "f" in prefix:
                blob = None
            else:
                blob = body.encode("utf-8", "surrogateescape") if "r" in prefix else _py_decode(body)
            if blob is not None:
                cur = bytearray(blob) if cur is None else cur + blob
            k = i
            while k < n and src[k] in " \t":
                k += 1
            if k < n and _PY_PREFIX.match(src, k):
                i = k
                continue
            if cur is not None:
                blobs.append(bytes(cur))
            cur = None
            continue
        i += 1
    if cur is not None:
        blobs.append(bytes(cur))
    return _pieces(blobs)


# --- Haskell ------------------------------------------------------------------------

_ASCII = ["NUL", "SOH", "STX", "ETX", "EOT", "ENQ", "ACK", "BEL", "BS", "HT", "LF", "VT", "FF", "CR",
          "SO", "SI", "DLE", "DC1", "DC2", "DC3", "DC4", "NAK", "SYN", "ETB", "CAN", "EM", "SUB", "ESC",
          "FS", "GS", "RS", "US", "SP"]
_ASCII_CODE = {name: i for i, name in enumerate(_ASCII)} | {"DEL": 127}
_ASCII_RE = re.compile("|".join(sorted(_ASCII_CODE, key=len, reverse=True)))
_HS_SIMPLE = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, "\\": 92, '"': 34, "'": 39}


def _hs_string(src: str, j: int) -> tuple[bytes | None, int]:
    """Decode the string whose body starts at j; (bytes, index after the closing quote)."""
    out, n = bytearray(), len(src)
    while j < n:
        c = src[j]
        if c == '"':
            return bytes(out), j + 1
        if c == "\n":
            return None, j
        if c != "\\":
            out += c.encode("utf-8", "surrogateescape")
            j += 1
            continue
        e = src[j + 1] if j + 1 < n else ""
        if e in _HS_SIMPLE:
            out.append(_HS_SIMPLE[e])
            j += 2
        elif e == "&":
            j += 2
        elif e.isspace():                      # string gap \   \
            k = src.find("\\", j + 1)
            if k < 0:
                return None, n
            j = k + 1
        elif e.isdigit():
            m = re.match(r"[0-9]+", src[j + 1:])
            out += chr(min(int(m.group(0)), 0x10FFFF)).encode("utf-8", "surrogatepass")
            j += 1 + len(m.group(0))
        elif e == "x" and re.match(r"[0-9a-fA-F]", src[j + 2:j + 3]):
            m = re.match(r"[0-9a-fA-F]+", src[j + 2:])
            out += chr(min(int(m.group(0), 16), 0x10FFFF)).encode("utf-8", "surrogatepass")
            j += 2 + len(m.group(0))
        elif e == "o" and re.match(r"[0-7]", src[j + 2:j + 3]):
            m = re.match(r"[0-7]+", src[j + 2:])
            out += chr(min(int(m.group(0), 8), 0x10FFFF)).encode("utf-8", "surrogatepass")
            j += 2 + len(m.group(0))
        elif e == "^" and j + 2 < n:
            out.append((ord(src[j + 2]) - 64) & 0x7F)
            j += 3
        else:
            m = _ASCII_RE.match(src, j + 1)
            if m:
                out.append(_ASCII_CODE[m.group(0)])
                j = m.end()
            else:
                out += e.encode("utf-8", "surrogateescape")
                j += 2
    return None, n


_HS_MODULE = re.compile(r"^module\s+([A-Z][A-Za-z0-9_']*(?:\.[A-Z][A-Za-z0-9_']*)*)", re.M)


def haskell_literals(src: str, literate: bool = False) -> set[bytes]:
    if literate:
        src = "\n".join(line[1:] if line.startswith(">") else "" for line in src.splitlines())
    blobs: list[bytes] = [m.group(1).encode("ascii") for m in _HS_MODULE.finditer(src)]
    i, n, depth = 0, len(src), 0
    while i < n:
        if src.startswith("{-", i):
            depth += 1
            i += 2
            continue
        if depth:
            if src.startswith("-}", i):
                depth -= 1
                i += 2
            else:
                i += 1
            continue
        c = src[i]
        if src.startswith("--", i) and (i + 2 >= n or src[i + 2] not in "!#$%&*+./<=>?@\\^|~:"):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == '"':
            blob, i = _hs_string(src, i + 1)
            if blob is not None:
                blobs.append(blob)
            continue
        if c == "'" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'")):
            m = re.match(r"'(\\[^']{1,8}|[^'\\\n])'", src[i:])
            i += len(m.group(0)) if m else 1
            continue
        i += 1
    return _pieces(blobs)


def file_literals(path: str, data: bytes) -> set[bytes]:
    text = lexer.source_text(data)
    if path.endswith(C_SUFFIXES):
        return lexer.literals(text)
    if path.endswith(CYTHON_SUFFIXES):
        return cython_literals(text)
    if path.endswith(HASKELL_SUFFIXES):
        return haskell_literals(text, literate=path.endswith(".lhs"))
    return set()


def source_literals3(tarball: Path) -> set[bytes]:
    out: set[bytes] = set()
    with open(tarball, "rb") as f:
        for path, data in stream.tar_files(f, lambda p: p.endswith(SUFFIXES),
                                           max_member=spec.MAX_SOURCE_FILE_BYTES):
            out |= file_literals(path, data)
    return out
