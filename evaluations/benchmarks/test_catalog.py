"""Package catalog without Syft, and the file-integrity check (synthetic root file systems)."""
import base64
import hashlib
import os

import pytest

from devsecops.catalog import catalog

LIBZ = b"\x7fELF fake zlib"
GZIP = b"\x7fELF fake gzip"


def md5(b):
    return hashlib.md5(b).hexdigest()


def _w(root, path, data, mode=None):
    p = root / path.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode())


@pytest.fixture
def debian(tmp_path):
    r = tmp_path / "deb"
    _w(r, "/etc/os-release", 'ID=debian\nVERSION_ID="12"\n')
    _w(r, "/etc/debian_version", "12.15\n")
    _w(r, "/var/lib/dpkg/status", """Package: zlib1g
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Source: zlib (1:1.2.13.dfsg-1)
Version: 1:1.2.13.dfsg-1

Package: gzip
Status: install ok installed
Architecture: amd64
Version: 1.12-1
Conffiles:
 /etc/gzip.conf 0123456789abcdef0123456789abcdef

Package: oldpkg
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1
""")
    # merged /usr: the database says /lib/..., the file lives in /usr/lib/...
    (r / "usr/lib/x86_64-linux-gnu").mkdir(parents=True)
    os.symlink("usr/lib", r / "lib")
    _w(r, "/usr/lib/x86_64-linux-gnu/libz.so.1.2.13", LIBZ)
    _w(r, "/var/lib/dpkg/info/zlib1g:amd64.list", "/.\n/lib/x86_64-linux-gnu/libz.so.1.2.13\n")
    _w(r, "/var/lib/dpkg/info/zlib1g:amd64.md5sums",
       f"{md5(LIBZ)}  lib/x86_64-linux-gnu/libz.so.1.2.13\n")
    _w(r, "/usr/bin/gzip", GZIP)
    _w(r, "/etc/gzip.conf", "edited by the admin")
    _w(r, "/var/lib/dpkg/info/gzip.md5sums",
       f"{md5(GZIP)}  usr/bin/gzip\n{md5(b'doc')}  usr/share/doc/gzip/README\n"
       f"{md5(b'orig')}  etc/gzip.conf\n")
    _w(r, "/etc/dpkg/dpkg.cfg.d/docker", "path-exclude /usr/share/doc/*\npath-include /usr/share/doc/*/copyright\n")
    return r


def _props(c):
    return {p["name"]: p["value"] for p in c["properties"]}


def test_dpkg_catalog_matches_syft_purl_form(debian):
    bom, s = catalog(f"dir:{debian}")
    purls = {c["purl"] for c in bom["components"]}
    assert purls == {
        "pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&distro=debian-12.15&upstream=zlib%401%3A1.2.13.dfsg-1",
        "pkg:deb/debian/gzip@1.12-1?arch=amd64&distro=debian-12.15",
    }                                     # oldpkg (config-files only) is not installed
    assert s["packages"]["deb"] == 2


def test_integrity_verified_with_usrmerge_exclusions_and_conffiles(debian):
    bom, s = catalog(f"dir:{debian}", do_verify=True)
    by = {c["name"]: _props(c) for c in bom["components"]}
    assert by["zlib1g"]["devsecops:integrity"] == "verified"          # found through the /lib symlink
    gz = by["gzip"]
    assert gz["devsecops:integrity"] == "verified"                     # doc excluded, conffile skipped
    assert "excluded=1" in gz["devsecops:integrity:detail"]
    assert "conffiles_skipped=1" in gz["devsecops:integrity:detail"]
    assert s["integrity"] == {"verified": 2}


def test_integrity_flags_a_replaced_library(debian):
    _w(debian, "/usr/lib/x86_64-linux-gnu/libz.so.1.2.13", b"\x7fELF a different zlib")
    bom, s = catalog(f"dir:{debian}", do_verify=True)
    z = next(_props(c) for c in bom["components"] if c["name"] == "zlib1g")
    assert z["devsecops:integrity"] == "modified"
    assert z["devsecops:integrity:modified"] == "/lib/x86_64-linux-gnu/libz.so.1.2.13"
    assert s["modified"][0]["package"] == "zlib1g"


def test_missing_file_not_excluded_is_incomplete(debian):
    (debian / "usr/bin/gzip").unlink()
    bom, _ = catalog(f"dir:{debian}", do_verify=True)
    gz = next(_props(c) for c in bom["components"] if c["name"] == "gzip")
    assert gz["devsecops:integrity"] == "incomplete"


def test_diversion_is_followed(debian):
    (debian / "usr/bin/gzip").rename(debian / "usr/bin/gzip.distrib")
    _w(debian, "/var/lib/dpkg/diversions", "/usr/bin/gzip\n/usr/bin/gzip.distrib\nsomepkg\n")
    bom, _ = catalog(f"dir:{debian}", do_verify=True)
    gz = next(_props(c) for c in bom["components"] if c["name"] == "gzip")
    assert gz["devsecops:integrity"] == "verified"


def test_distroless_status_d(tmp_path):
    r = tmp_path / "dl"
    _w(r, "/etc/os-release", "ID=debian\nVERSION_ID=12\n")
    _w(r, "/var/lib/dpkg/status.d/libc6", "Package: libc6\nVersion: 2.36-9+deb12u10\nArchitecture: amd64\nSource: glibc\n")
    _w(r, "/var/lib/dpkg/status.d/libc6.md5sums", f"{md5(b'libc')}  lib/libc.so.6\n")
    _w(r, "/lib/libc.so.6", b"libc")
    bom, s = catalog(f"dir:{r}", do_verify=True)
    (c,) = bom["components"]
    assert c["purl"] == "pkg:deb/debian/libc6@2.36-9%2Bdeb12u10?arch=amd64&distro=debian-12&upstream=glibc"
    assert _props(c)["devsecops:integrity"] == "verified"


@pytest.fixture
def alpine(tmp_path):
    r = tmp_path / "alp"
    lib = b"\x7fELF musl-built zlib"
    q1 = lambda b: "Q1" + base64.b64encode(hashlib.sha1(b).digest()).decode()   # noqa: E731
    _w(r, "/etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n")
    _w(r, "/lib/libz.so.1.3.1", lib)
    os.symlink("libz.so.1.3.1", r / "lib/libz.so.1")
    _w(r, "/etc/motd", "changed")
    _w(r, "/lib/apk/db/installed", f"""C:Q1abc=
P:zlib
V:1.3.1-r1
A:x86_64
o:zlib
L:Zlib
F:lib
R:libz.so.1
Z:{q1(b'libz.so.1.3.1')}
R:libz.so.1.3.1
Z:{q1(lib)}

P:alpine-baselayout-data
V:3.6.5-r0
A:x86_64
o:alpine-baselayout
F:etc
R:motd
Z:{q1(b'original')}
R:hostname
Z:{q1(b'')}
""")
    _w(r, "/etc/hostname", "container-id")
    return r


def test_apk_catalog_and_integrity(alpine):
    bom, s = catalog(f"dir:{alpine}", do_verify=True)
    by = {c["name"]: c for c in bom["components"]}
    assert by["zlib"]["purl"] == "pkg:apk/alpine/zlib@1.3.1-r1?arch=x86_64&distro=alpine-3.20.3"
    assert by["alpine-baselayout-data"]["purl"].endswith("&upstream=alpine-baselayout")
    assert _props(by["zlib"])["devsecops:integrity"] == "verified"       # symlink checked by its target text
    base = _props(by["alpine-baselayout-data"])
    assert base["devsecops:integrity"] == "config-changed"               # /etc edited; hostname is runtime
    assert "runtime=1" in base["devsecops:integrity:detail"]
    assert by["zlib"]["licenses"] == [{"license": {"name": "Zlib"}}]


def test_apk_replaced_library_is_modified(alpine):
    _w(alpine, "/lib/libz.so.1.3.1", b"\x7fELF patched")
    bom, _ = catalog(f"dir:{alpine}", do_verify=True)
    z = next(_props(c) for c in bom["components"] if c["name"] == "zlib")
    assert z["devsecops:integrity"] == "modified"


def test_python_dist_info_and_record(tmp_path):
    r = tmp_path / "py"
    site = "/usr/lib/python3.12/site-packages"
    code = b"print('hi')\n"
    h = base64.urlsafe_b64encode(hashlib.sha256(code).digest()).rstrip(b"=").decode()
    _w(r, f"{site}/Flask_Login-0.6.3.dist-info/METADATA", "Metadata-Version: 2.1\nName: Flask_Login\nVersion: 0.6.3\n\nbody")
    _w(r, f"{site}/Flask_Login-0.6.3.dist-info/RECORD",
       f"flask_login/__init__.py,sha256={h},12\nFlask_Login-0.6.3.dist-info/RECORD,,\n")
    _w(r, f"{site}/flask_login/__init__.py", code)
    bom, s = catalog(f"dir:{r}", do_verify=True)
    (c,) = bom["components"]
    assert c["purl"] == "pkg:pypi/flask-login@0.6.3"
    assert _props(c)["devsecops:integrity"] == "verified"
    _w(r, f"{site}/flask_login/__init__.py", b"import os; os.system('x')\n")
    bom, _ = catalog(f"dir:{r}", do_verify=True)
    assert _props(bom["components"][0])["devsecops:integrity"] == "modified"


def test_symlink_resolution_stays_inside_the_source(tmp_path):
    from binsbom.source import open_source
    r = tmp_path / "esc"
    _w(r, "/etc/os-release", "ID=debian\n")
    os.symlink("/../../../../etc", r / "up")
    res = open_source(f"dir:{r}")
    assert res.resolve("/up/os-release") == "/etc/os-release"          # ".." stops at the source root
    os.symlink("loop", r / "loop")
    assert res.resolve("/loop/x") is None


def test_status_d_names_with_dots_and_nothing_checked(tmp_path):
    r = tmp_path / "dl2"
    _w(r, "/etc/os-release", "ID=debian\nVERSION_ID=12\n")
    _w(r, "/var/lib/dpkg/status.d/libpython3.11-minimal", "Package: libpython3.11-minimal\nVersion: 3.11.2-6\nArchitecture: amd64\nSource: python3.11\n")
    _w(r, "/var/lib/dpkg/status.d/libpython3.11-minimal.md5sums", f"{md5(b'x')}  etc/hosts\n")
    bom, s = catalog(f"dir:{r}", do_verify=True)
    (c,) = bom["components"]
    assert c["name"] == "libpython3.11-minimal"
    assert _props(c)["devsecops:integrity"] == "not-checked"    # its only file is runtime-managed


def test_record_csv_quoting(tmp_path):
    r = tmp_path / "py2"
    site = "/usr/lib/python3.12/site-packages"
    code = b"x"
    h = base64.urlsafe_b64encode(hashlib.sha256(code).digest()).rstrip(b"=").decode()
    _w(r, f"{site}/a-1.dist-info/METADATA", "Name: a\nVersion: 1\n")
    _w(r, f"{site}/a-1.dist-info/RECORD", f'"a/odd,name.py",sha256={h},1\n')
    _w(r, f"{site}/a/odd,name.py", code)
    bom, _ = catalog(f"dir:{r}", do_verify=True)
    assert _props(bom["components"][0])["devsecops:integrity"] == "verified"


def test_dpkg_glob_star_crosses_slash():
    """Observed with dpkg 1.21 (Debian 12): path-include /usr/share/doc/*/copyright kept
    /usr/share/doc/t/sub/copyright, so '*' matches '/' (fnmatch without FNM_PATHNAME)."""
    import fnmatch
    assert fnmatch.fnmatchcase("/usr/share/doc/t/sub/copyright", "/usr/share/doc/*/copyright")


def test_replaced_library_is_named_by_its_version_string(alpine):
    """A packaged zlib whose .so was swapped for another build: the integrity check says modified,
    and the version string inside the new file says which release it is now."""
    from devsecops.catalog import _upstream
    assert _upstream("1:1.2.13.dfsg-1+deb12u1") == "1.2.13" and _upstream("1.3.1-r1") == "1.3.1"
    import subprocess, shutil
    if not shutil.which("gcc"):
        pytest.skip("needs gcc")
    src = 'const char deflate_copyright[] = " deflate 1.2.8 Copyright 1995-2013 Jean-loup Gailly and Mark Adler ";\n' \
          'const char *f(void){return deflate_copyright;}'
    out = alpine / "lib/libz.so.1.3.1"
    subprocess.run(["gcc", "-x", "c", "-", "-shared", "-fPIC", "-o", str(out)], input=src.encode(), check=True)
    bom, s = catalog(f"dir:{alpine}", do_verify=True)
    z = next(c for c in bom["components"] if c["name"] == "zlib")
    assert _props(z)["devsecops:integrity"] == "modified"
    says = s["modified"][0]["file_says"][0]
    assert (says["library"], says["file_says"], says["package_upstream"], says["differs"]) == ("zlib", "1.2.8", "1.3.1", True)
