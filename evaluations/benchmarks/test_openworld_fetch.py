"""open-world fetch: URL policy, caps, retries, sha256 gate, InRelease signature (no network)."""
import hashlib
import io
import os
import shutil
import subprocess
import urllib.error

import pytest

from binsbom.openworld import fetch
from binsbom.openworld.fetch import FetchError


class _Resp(io.BytesIO):
    def __init__(self, body, length=True):
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body))} if length else {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    def __init__(self, *outcomes):
        self.outcomes, self.calls = list(outcomes), []

    def open(self, url, timeout):
        self.calls.append(url)
        o = self.outcomes.pop(0)
        if isinstance(o, BaseException):
            raise o
        return o


URL = "https://deb.debian.org/debian/pool/main/z/zlib/x.deb"


@pytest.mark.parametrize("url", ["http://deb.debian.org/x", "https://evil.example/x",
                                 "https://deb.debian.org:8443/x", "https://u:p@deb.debian.org/x",
                                 "ftp://deb.debian.org/x"])
def test_url_policy(url):
    with pytest.raises(FetchError):
        fetch.check_url(url)


def test_download_ok_and_sha(tmp_path):
    body = b"payload" * 100
    got = fetch.download(URL, tmp_path / "f", opener=FakeOpener(_Resp(body)))
    assert got == hashlib.sha256(body).hexdigest() and (tmp_path / "f").read_bytes() == body


def test_download_caps(tmp_path):
    with pytest.raises(FetchError, match="cap-exceeded"):
        fetch.download(URL, tmp_path / "f", max_bytes=10, opener=FakeOpener(_Resp(b"x" * 11)))
    with pytest.raises(FetchError, match="cap-exceeded"):
        fetch.download(URL, tmp_path / "f", max_bytes=10, opener=FakeOpener(_Resp(b"x" * 11, length=False)))
    assert not list(tmp_path.iterdir())          # no partial file left behind


def test_retries_then_success_and_404_not_retried(tmp_path):
    op = FakeOpener(urllib.error.URLError("reset"), TimeoutError(), _Resp(b"ok"))
    fetch.download(URL, tmp_path / "f", retries=3, opener=op, sleep=lambda s: None)
    assert len(op.calls) == 3
    op = FakeOpener(urllib.error.HTTPError(URL, 404, "nf", {}, None), _Resp(b"never"))
    with pytest.raises(FetchError, match="404"):
        fetch.download(URL, tmp_path / "g", retries=3, opener=op, sleep=lambda s: None)
    assert len(op.calls) == 1
    op = FakeOpener(*[urllib.error.URLError("down")] * 3)
    with pytest.raises(FetchError, match="download-failed"):
        fetch.download(URL, tmp_path / "h", retries=2, opener=op, sleep=lambda s: None)


class _Req:
    full_url = "https://snapshot.debian.org/archive/debian/20261220T204557Z/dists/bookworm/InRelease"


def test_redirect_handler_refuses():
    h = fetch._NoRedirect()
    with pytest.raises(FetchError, match="redirect"):
        h.redirect_request(_Req(), None, 302, "Found", {}, "https://evil.example/")


SHA1 = "736a99b8b096598d48c438eb356bd074fecfbf23"


@pytest.mark.parametrize("new,ok", [
    (f"https://snapshot.debian.org/file/{SHA1}/InRelease", True),
    (f"https://snapshot.debian.org/file/{SHA1}/zlib_1.2.13.dfsg.orig.tar.xz", True),
    (f"http://snapshot.debian.org/file/{SHA1}/InRelease", False),
    (f"https://evil.example/file/{SHA1}/InRelease", False),
    (f"https://snapshot.debian.org:8080/file/{SHA1}/InRelease", False),
    (f"https://snapshot.debian.org/file/{SHA1}/../x", False),
    ("https://snapshot.debian.org/archive/debian/other/InRelease", False),
    (f"https://snapshot.debian.org/file/{SHA1}/InRelease?x=1", False),
])
def test_snapshot_redirect_shape(new, ok):
    assert fetch.redirect_allowed(_Req.full_url, new) is ok
    assert fetch.redirect_allowed("https://deb.debian.org/debian/x", new) is False


def test_fetch_verified_gate(tmp_path):
    body = b"archive bytes"
    good = hashlib.sha256(body).hexdigest()
    p = fetch.fetch_verified([URL], good, tmp_path / "a", opener=FakeOpener(_Resp(body)))
    assert p.read_bytes() == body
    with pytest.raises(FetchError, match="verify-failed"):
        fetch.fetch_verified([URL], "0" * 64, tmp_path / "b", opener=FakeOpener(_Resp(body)))
    assert not (tmp_path / "b").exists()
    # a bad copy on the mirror falls through to the snapshot
    op = FakeOpener(_Resp(b"corrupt"), _Resp(body))
    fetch.fetch_verified([URL, "https://snapshot.debian.org/archive/debian/x"], good, tmp_path / "d", opener=op)
    assert (tmp_path / "d").read_bytes() == body
    # first URL 404, second serves the file
    op = FakeOpener(urllib.error.HTTPError(URL, 404, "nf", {}, None), _Resp(body))
    fetch.fetch_verified([URL, "https://snapshot.debian.org/archive/debian/x"], good, tmp_path / "c", opener=op)
    assert len(op.calls) == 2


def test_release_hashes():
    text = ("Origin: Debian\nSuite: stable\nSHA256:\n"
            " " + "a" * 64 + " 123 main/source/Sources.xz\n"
            " " + "b" * 64 + " 456 main/binary-amd64/Packages.xz\n")
    h = fetch.release_hashes(text)
    assert h["main/source/Sources.xz"] == ("a" * 64, 123)
    with pytest.raises(FetchError):
        fetch.release_hashes("Origin: Debian\n")


@pytest.mark.skipif(not (shutil.which("gpg") and shutil.which("gpgv")), reason="gpg/gpgv not available")
def test_inrelease_signature(tmp_path):
    home = tmp_path / "gnupg"
    home.mkdir(mode=0o700)
    env = dict(os.environ, GNUPGHOME=str(home))
    run = lambda *a, **k: subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback",
                                          "--passphrase", "", *a], env=env, check=True,
                                         capture_output=True, **k)
    run("--quick-gen-key", "test archive <test@example.invalid>", "ed25519", "sign", "never")
    run("--export", "--output", str(tmp_path / "keyring.gpg"))
    (tmp_path / "Release").write_text("Origin: Test\nSHA256:\n " + "c" * 64 + " 1 main/x\n")
    run("--clearsign", "--output", str(tmp_path / "InRelease"), str(tmp_path / "Release"))
    signed = fetch.verify_inrelease(tmp_path / "InRelease", tmp_path / "keyring.gpg")
    assert fetch.release_hashes(signed)["main/x"] == ("c" * 64, 1)
    tampered = (tmp_path / "InRelease").read_text().replace("c" * 64, "d" * 64)
    (tmp_path / "Bad").write_text(tampered)
    with pytest.raises(FetchError, match="verify-failed"):
        fetch.verify_inrelease(tmp_path / "Bad", tmp_path / "keyring.gpg")
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-gen-key", "other <o@example.invalid>", "ed25519", "sign", "never"],
                   env=dict(os.environ, GNUPGHOME=str(other)), check=True, capture_output=True)
    subprocess.run(["gpg", "--export", "--output", str(tmp_path / "wrong.gpg")],
                   env=dict(os.environ, GNUPGHOME=str(other)), check=True, capture_output=True)
    with pytest.raises(FetchError, match="verify-failed"):
        fetch.verify_inrelease(tmp_path / "InRelease", tmp_path / "wrong.gpg")
