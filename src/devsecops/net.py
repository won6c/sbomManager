"""Download a fixed https URL into memory: size and time caps, one host, no redirects."""
from __future__ import annotations

import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from binsbom.openworld.fetch import FetchError, download

__all__ = ["FetchError", "get_bytes"]


def get_bytes(url: str, max_bytes: int, **kw) -> bytes:
    """`url` comes from code or the trusted config, so its own host is the one allowed host."""
    with tempfile.TemporaryDirectory() as d:
        dest = Path(d) / "body"
        download(url, dest, max_bytes=max_bytes, hosts=(urlsplit(url).hostname,), **kw)
        return dest.read_bytes()
