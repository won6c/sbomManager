"""Opt-in network access for the open-world path (plan §2.2 network, §4 integrity).

- HTTPS only, hosts in `spec.ALLOWED_HOSTS` only, redirects refused — with one exception:
  snapshot.debian.org answers every archive path with a 302 to its own content-addressed
  store (`/file/<sha1>/<name>`, same host). Only that exact shape is followed; the bytes
  are still checked against the signed sha256;
- size and time caps per file, a fixed number of retries;
- a request carries only an archive path (source package name and version);
- the chain of trust is InRelease (OpenPGP, checked with `gpgv` against a given
  keyring) -> index sha256 -> file sha256. A file is parsed only after its sha256
  matched; until then it lives in a temporary file that is removed on mismatch.
"""
from __future__ import annotations

import hashlib
import lzma
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

from . import spec
from .debian import checksums, stanzas


class FetchError(Exception):
    def __init__(self, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason              # a spec.FAILURES class


_SNAPSHOT_FILE = re.compile(r"/file/[0-9a-f]{40}/[A-Za-z0-9._+~-]+")


def redirect_allowed(old: str, new: str) -> bool:
    a, b = urllib.parse.urlsplit(old), urllib.parse.urlsplit(new)
    return (a.scheme == b.scheme == "https" and a.hostname == b.hostname == "snapshot.debian.org"
            and b.port is None and not b.query and not b.username
            and _SNAPSHOT_FILE.fullmatch(b.path) is not None)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 1

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if redirect_allowed(req.full_url, newurl):
            return super().redirect_request(req, fp, code, msg, headers, newurl)
        raise FetchError("download-failed", f"redirect {code} to {newurl} refused")


_OPENER = urllib.request.build_opener(_NoRedirect)
_OPENER.addheaders = [("User-Agent", "binsbom-openworld")]


def check_url(url: str, hosts=spec.ALLOWED_HOSTS) -> None:
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https":
        raise FetchError("download-failed", f"not https: {url}")
    if u.hostname not in hosts or u.port not in (None, 443) or u.username or u.password:
        raise FetchError("download-failed", f"host not allowed: {u.hostname}")


def download(url: str, dest: Path, *, max_bytes: int = spec.MAX_DOWNLOAD_BYTES,
             timeout: float = spec.DOWNLOAD_TIMEOUT_SECONDS, retries: int = spec.DOWNLOAD_RETRIES,
             hosts=spec.ALLOWED_HOSTS, opener=None, sleep: Callable[[float], None] = time.sleep) -> str:
    """Write `url` to `dest`; return its sha256. A 404 is not retried."""
    check_url(url, hosts)
    opener = opener or _OPENER
    last = None
    for attempt in range(retries + 1):
        if attempt:
            sleep(min(30, 2 ** attempt))
        tmp = dest.with_name(dest.name + ".part")
        try:
            start = time.monotonic()
            h = hashlib.sha256()
            n = 0
            with opener.open(url, timeout=spec.CONNECT_TIMEOUT_SECONDS) as r, open(tmp, "wb") as out:
                length = r.headers.get("Content-Length")
                if length and int(length) > max_bytes:
                    raise FetchError("cap-exceeded", f"{url}: {length} bytes")
                while True:
                    chunk = r.read(1 << 16)
                    if not chunk:
                        break
                    n += len(chunk)
                    if n > max_bytes:
                        raise FetchError("cap-exceeded", f"{url}: over {max_bytes} bytes")
                    if time.monotonic() - start > timeout:
                        raise FetchError("cap-exceeded", f"{url}: over {timeout}s")
                    h.update(chunk)
                    out.write(chunk)
            os.replace(tmp, dest)
            return h.hexdigest()
        except FetchError as e:
            tmp.unlink(missing_ok=True)
            if e.reason == "cap-exceeded" or "redirect" in str(e):
                raise
            last = e
        except urllib.error.HTTPError as e:
            tmp.unlink(missing_ok=True)
            if e.code == 404:
                raise FetchError("download-failed", f"{url}: 404") from None
            last = e
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            tmp.unlink(missing_ok=True)
            last = e
    raise FetchError("download-failed", f"{url}: {last}")


def fetch_verified(urls: list[str], sha256: str, dest: Path, **kw) -> Path:
    """First URL that yields bytes with this sha256 -> dest. A mismatch removes the file."""
    errors, mismatched = [], False
    for url in urls:
        try:
            got = download(url, dest, **kw)
        except FetchError as e:
            if e.reason == "cap-exceeded":
                raise
            errors.append(str(e))
            continue
        if got == sha256.lower():
            return dest
        dest.unlink(missing_ok=True)
        mismatched = True
        errors.append(f"{url}: sha256 {got} != {sha256}")
    raise FetchError("verify-failed" if mismatched else "download-failed", "; ".join(errors))


def verify_inrelease(path: Path, keyring: Path, gpgv: str = "gpgv") -> str:
    """Signed text of an InRelease file, or FetchError('verify-failed')."""
    if not shutil.which(gpgv):
        raise FetchError("verify-failed", "gpgv not found")
    r = subprocess.run([gpgv, "--keyring", str(keyring), "--output", "-", str(path)],
                       capture_output=True, timeout=60)
    if r.returncode != 0:
        raise FetchError("verify-failed", r.stderr.decode("utf-8", "replace").strip()[-300:])
    return r.stdout.decode("utf-8")


def release_hashes(signed: str) -> dict[str, tuple[str, int]]:
    """path -> (sha256, size) from the SHA256 field of a Release text."""
    for st in stanzas(signed):
        if "SHA256" in st:
            return {name: (h, size) for h, size, name in checksums(st["SHA256"])}
    raise FetchError("verify-failed", "no SHA256 field in Release")


class Archive:
    """One frozen Debian snapshot: indexes from snapshot.debian.org at `timestamp`,
    pool files from deb.debian.org first, the snapshot as fallback; all sha256-checked."""

    SNAPSHOT = "https://snapshot.debian.org/archive/debian/{ts}/"
    MIRROR = "https://deb.debian.org/debian/"

    def __init__(self, timestamp: str, suite: str, keyring: Path, work: Path, **kw):
        self.ts, self.suite, self.keyring, self.work, self.kw = timestamp, suite, keyring, work, kw
        self.work.mkdir(parents=True, exist_ok=True)
        self._hashes: dict[str, tuple[str, int]] | None = None

    @property
    def base(self) -> str:
        return self.SNAPSHOT.format(ts=self.ts)

    def inrelease(self) -> dict[str, tuple[str, int]]:
        if self._hashes is None:
            p = self.work / f"InRelease.{self.suite}.{self.ts}"
            if not p.exists():
                download(f"{self.base}dists/{self.suite}/InRelease", p, **self.kw)
            self._hashes = release_hashes(verify_inrelease(p, self.keyring))
        return self._hashes

    def index(self, rel: str) -> str:
        """A signed index such as `main/source/Sources.xz`, decompressed."""
        sha, _size = self.inrelease().get(rel, (None, 0))
        if sha is None:
            raise FetchError("verify-failed", f"{rel} not listed in InRelease")
        p = self.work / f"{self.suite}.{rel.replace('/', '_')}.{sha[:16]}"
        if not p.exists() or _sha256(p) != sha:
            fetch_verified([f"{self.base}dists/{self.suite}/{rel}"], sha, p, **self.kw)
        raw = p.read_bytes()
        return (lzma.decompress(raw) if rel.endswith(".xz") else raw).decode("utf-8")

    def pool_file(self, path: str, sha256: str) -> Path:
        """A pool file (`pool/main/...`) in a fresh temporary file; the caller removes it."""
        fd, name = tempfile.mkstemp(dir=self.work, suffix=".pool")
        os.close(fd)
        dest = Path(name)
        try:
            return fetch_verified([self.MIRROR + path, self.base + path], sha256, dest, **self.kw)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
