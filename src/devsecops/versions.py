"""Version ordering for distro packages, written from the reference algorithms (no libraries).

dpkg: Debian Policy 5.6.12 and dpkg's verrevcmp (lib/dpkg/version.c).
apk:  apk-tools 2 version.c (tokens: digits, letter, _suffix[N], -rN).

Each compare returns <0, 0 or >0. A version these grammars do not accept raises
ValueError: the caller decides (the matcher reports "not assessed", never a guess).
"""
from __future__ import annotations

import re
from functools import cmp_to_key

# ------------------------------------------------------------------ dpkg

_EPOCH = re.compile(r"^(\d+):")


def dpkg_parse(v: str) -> tuple[int, str, str]:
    """(epoch, upstream, revision). A missing revision is "" which orders like "0"."""
    v = v.strip()
    if not v or any(c.isspace() for c in v):
        raise ValueError(f"not a dpkg version: {v!r}")
    epoch = 0
    m = _EPOCH.match(v)
    if m:
        epoch, v = int(m.group(1)), v[m.end():]
    elif ":" in v.split("-", 1)[0] and not v[0].isdigit():
        raise ValueError(f"bad epoch: {v!r}")
    upstream, sep, revision = v.rpartition("-")
    if not sep:
        upstream, revision = v, ""
    if not upstream or not upstream[0].isdigit():
        raise ValueError(f"upstream must start with a digit: {v!r}")
    return epoch, upstream, revision


def _order(c: str) -> int:
    if "0" <= c <= "9":
        return 0
    if ("a" <= c <= "z") or ("A" <= c <= "Z"):
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _order(a[i]) if i < la else 0
            bc = _order(b[j]) if j < lb else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and a[i].isdigit() and j < lb and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def dpkg_compare(a: str, b: str) -> int:
    ea, ua, ra = dpkg_parse(a)
    eb, ub, rb = dpkg_parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _verrevcmp(ua, ub) or _verrevcmp(ra, rb)


# ------------------------------------------------------------------ apk

_INVALID, _DIGIT_OR_ZERO, _DIGIT, _LETTER, _SUFFIX, _SUFFIX_NO, _REVISION_NO, _END = range(-1, 7)
_PRE = ("alpha", "beta", "pre", "rc")
_POST = ("cvs", "svn", "git", "hg", "p")


def _next_type(t: int, s: str, i: int) -> tuple[int, int]:
    """Classify the separator at s[i] given the previous token type; returns (type, new index)."""
    if i >= len(s):
        return _END, i
    c = s[i]
    if t in (_DIGIT, _DIGIT_OR_ZERO) and "a" <= c <= "z":
        n = _LETTER
    elif t == _LETTER and c.isdigit():
        n = _DIGIT
    elif t == _SUFFIX and c.isdigit():
        n = _SUFFIX_NO
    else:
        n = _INVALID
        if c == ".":
            n = _DIGIT_OR_ZERO
        elif c == "_":
            n = _SUFFIX
        elif c == "-":
            if i + 1 < len(s) and s[i + 1] == "r":
                n = _REVISION_NO
                i += 1
        i += 1
    if n < t and not ((n == _DIGIT_OR_ZERO and t == _DIGIT) or (n == _SUFFIX and t == _SUFFIX_NO)
                      or (n == _DIGIT and t == _LETTER)):
        n = _INVALID
    return n, i


def _get_token(t: int, s: str, i: int) -> tuple[int, int, int]:
    """(value, new type, new index) for the token of type t starting at s[i]."""
    if i >= len(s):
        return 0, _END, i
    v, j, nt = 0, i, _INVALID
    if t == _DIGIT_OR_ZERO and s[j] == "0":
        # leading zeros after a dot get a value of minus their count; digits that follow are the next token
        while j < len(s) and s[j] == "0":
            j += 1
        v = -(j - i)
        if j < len(s) and (s[j].isdigit() or s[j] == "."):
            nt = _DIGIT     # apk-tools: an empty digit token (value 0) follows before the next component
    elif t in (_DIGIT_OR_ZERO, _DIGIT, _SUFFIX_NO, _REVISION_NO):
        while j < len(s) and s[j].isdigit():
            v = v * 10 + ord(s[j]) - 48
            j += 1
    elif t == _LETTER:
        v, j = ord(s[j]), j + 1
    elif t == _SUFFIX:
        pre = next((k for k, w in enumerate(_PRE) if s.startswith(w, j)), None)
        if pre is not None:
            v, j, nt = pre - len(_PRE), j + len(_PRE[pre]), _SUFFIX_NO
        else:
            post = next((k for k, w in enumerate(_POST) if s.startswith(w, j)), None)
            if post is None:
                return -1, _INVALID, j
            v, j, nt = post, j + len(_POST[post]), _SUFFIX_NO
    else:
        return -1, _INVALID, j
    if j >= len(s):
        return v, _END, j
    if nt != _INVALID:
        return v, nt, j
    nt, j = _next_type(t, s, j)
    return v, nt, j


def apk_valid(v: str) -> bool:
    t, i = _DIGIT, 0
    while t not in (_END, _INVALID):
        _, t, i = _get_token(t, v, i)
    return t == _END and bool(v) and v[0].isdigit()


def apk_compare(a: str, b: str) -> int:
    if not apk_valid(a) or not apk_valid(b):
        raise ValueError(f"not an apk version: {a!r} / {b!r}")
    at = bt = _DIGIT
    av = bv = 0
    i = j = 0
    while at == bt and at not in (_END, _INVALID) and av == bv:
        av, at, i = _get_token(at, a, i)
        bv, bt, j = _get_token(bt, b, j)
    if av != bv:
        return -1 if av < bv else 1
    if at == bt:
        return 0
    # equal so far: the longer one is greater unless what follows is a pre-release suffix
    if at == _SUFFIX and _get_token(at, a, i)[0] < 0:
        return -1
    if bt == _SUFFIX and _get_token(bt, b, j)[0] < 0:
        return 1
    if at > bt:
        return -1
    if bt > at:
        return 1
    return 0


COMPARE = {"deb": dpkg_compare, "apk": apk_compare}


def sort_key(kind: str):
    return cmp_to_key(COMPARE[kind])
