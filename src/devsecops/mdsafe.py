"""Escaping for Markdown that a privileged job posts (PR comments).

Every value shown there comes, directly or through a scanner, from a build the PR controls
(package names, versions, paths). Each cell: printable characters only, Markdown/HTML
metacharacters escaped (no links, mentions, HTML, table breaks), length bounded.
"""
from __future__ import annotations

import re

_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+!|~@:])")


def md(v, limit: int = 120) -> str:
    t = "".join(ch for ch in str(v if v is not None else "") if ch.isprintable())[:limit]
    return _SPECIAL.sub(r"\\\1", t)
