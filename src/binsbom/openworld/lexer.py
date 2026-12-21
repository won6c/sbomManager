"""String literals of a C/C++ source file, the way the compiler would store them.

Frozen rules (plan §2.2 step 2):
- comments, character literals and `#include` operands are skipped;
- backslash-newline is spliced first (translation phase 2);
- adjacent literals separated only by whitespace or comments are concatenated;
  a literal next to a macro name (`"%" PRIu64`) is *not* joined: macros are not expanded;
- plain and `u8` literals are kept; `L`, `u`, `U` literals are stored as wide
  characters, so they are dropped;
- raw literals `R"d(...)d"` are taken verbatim;
- escapes: the simple ones, octal (1-3 digits), hex (`\\x`, any length, value <= 0xff),
  `\\u`/`\\U` as UTF-8; an unknown escape keeps the character;
- the decoded bytes are split at NUL (the binary stores the pieces as separate strings)
  and each piece goes through `strings.normalise`.
"""
from __future__ import annotations

import re

from .strings import normalise

_SIMPLE = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11,
           "\\": 92, '"': 34, "'": 39, "?": 63, "e": 27}
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PREFIX = re.compile(r"(u8|u|U|L)?(R)?\"")
_INCLUDE = re.compile(r"#\s*include\b[^\n]*")


def _decode(body: str) -> bytes:
    out = bytearray()
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c != "\\" or i + 1 >= n:
            out += c.encode("utf-8", "surrogateescape")
            i += 1
            continue
        e = body[i + 1]
        if e in _SIMPLE:
            out.append(_SIMPLE[e])
            i += 2
        elif e in "01234567":
            j = i + 1
            while j < n and j < i + 4 and body[j] in "01234567":
                j += 1
            out.append(int(body[i + 1:j], 8) & 0xFF)
            i = j
        elif e == "x":
            j = i + 2
            while j < n and body[j] in "0123456789abcdefABCDEF":
                j += 1
            v = int(body[i + 2:j], 16) if j > i + 2 else ord("x")
            out.append(v if v <= 0xFF else 0x3F)
            i = j
        elif e in "uU":
            width = 4 if e == "u" else 8
            hexpart = body[i + 2:i + 2 + width]
            try:
                out += chr(int(hexpart, 16)).encode("utf-8")
                i += 2 + width
            except (ValueError, OverflowError):
                out.append(ord(e))
                i += 2
        else:
            out += e.encode("utf-8", "surrogateescape")
            i += 2
    return bytes(out)


def _skip_ws_comments(src: str, i: int) -> int:
    n = len(src)
    while i < n:
        if src[i].isspace():
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j + 1
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            break
    return i


def _string_end(src: str, i: int) -> int:
    """Index just after the closing quote of the ordinary literal whose opening quote is at i-1."""
    n = len(src)
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i + 1
        elif c == "\n":
            return i                       # unterminated: stop at the line end
        else:
            i += 1
    return n


def raw_literals(src: str) -> list[tuple[bool, bytes]]:
    """(kept, decoded bytes) for every literal (after concatenation), in source order."""
    src = src.replace("\\\r\n", "").replace("\\\n", "")
    out: list[tuple[bool, bytes]] = []
    i, n = 0, len(src)
    line_start = True
    cur: bytearray | None = None
    cur_kept = True
    while i < n:
        c = src[i]
        if c == "\n":
            line_start = True
            i += 1
            continue
        if c.isspace():
            i += 1
            continue
        if src.startswith("//", i) or src.startswith("/*", i):
            j = _skip_ws_comments(src, i)
            if "\n" in src[i:j]:
                line_start = True
            i = j
            continue
        if line_start and c == "#":
            m = _INCLUDE.match(src, i)
            if m:
                i = m.end()
                continue
        line_start = False
        m = _PREFIX.match(src, i)
        if m:                              # identifiers are consumed whole below, so a prefix
                                           # letter here always starts a literal
            prefix, raw = m.group(1), m.group(2)
            j = m.end()
            if raw:
                k = src.find("(", j)
                delim = src[j:k] if 0 <= k - j <= 16 else None
                if delim is None or any(ch in delim for ch in ' \\()\t\n'):
                    i = j
                    continue
                close = src.find(")" + delim + '"', k + 1)
                if close < 0:
                    break
                body = src[k + 1:close].encode("utf-8", "surrogateescape")
                end = close + len(delim) + 2
            else:
                end = _string_end(src, j)
                body = _decode(src[j:end - 1] if src[end - 1:end] == '"' else src[j:end])
            kept = prefix in (None, "u8")
            if cur is None:
                cur, cur_kept = bytearray(body), kept
            else:
                cur += body
                cur_kept = cur_kept and kept
            i = _skip_ws_comments(src, end)
            if i < n and _PREFIX.match(src, i):
                continue                   # adjacent literal: concatenate
            out.append((cur_kept, bytes(cur)))
            cur = None
            continue
        if c == "'" and i and src[i - 1].isalnum():
            i += 1                         # C++14 digit separator: 1'000'000
            continue
        if c == "'":
            j = i + 1
            while j < n and src[j] not in "'\n":
                j += 2 if src[j] == "\\" else 1
            i = j + 1
            continue
        m = _IDENT.match(src, i)
        if m:
            i = m.end()
            continue
        i += 1
    if cur is not None:
        out.append((cur_kept, bytes(cur)))
    return out


def literals(src: str) -> set[bytes]:
    """The normalised strings a compiler could store for this file's literals."""
    found: set[bytes] = set()
    for kept, blob in raw_literals(src):
        if not kept:
            continue
        for piece in blob.split(b"\0"):
            s = normalise(piece)
            if s is not None:
                found.add(s)
    return found


def source_text(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")
