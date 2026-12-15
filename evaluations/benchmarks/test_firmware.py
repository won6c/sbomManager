"""Offline tests for the firmware slice: ELF hardening states on binaries compiled here (skipped without
gcc), section-header-stripped ELF, PEM inventory, root file system selection."""
import base64
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from devsecops import elf_hardening as eh
from devsecops import firmware as fw

GCC = shutil.which("gcc")
SRC = r"""
#include <string.h>
#include <stdio.h>
int main(int c, char **v) { char b[16]; strcpy(b, c > 1 ? v[1] : "x"); puts(b); return 0; }
"""


def build(tmp_path, name, *flags):
    src = tmp_path / "t.c"
    src.write_text(SRC)
    out = tmp_path / name
    subprocess.run([GCC, str(src), "-o", str(out), *flags], check=True, capture_output=True)
    return out


def states(path):
    r = eh.check_bytes(Path(path).read_bytes())
    return {i: r[i]["state"] for i in eh.ITEMS}


@pytest.mark.skipif(not GCC, reason="gcc not available")
def test_hardened_binary_all_present(tmp_path):
    b = build(tmp_path, "hard", "-O2", "-D_FORTIFY_SOURCE=2", "-fstack-protector-all", "-fPIE", "-pie",
              "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack")
    assert states(b) == {"nx": "present", "pie": "present", "relro": "present", "canary": "present",
                         "fortify": "present"}
    assert "full" in eh.check_bytes(b.read_bytes())["relro"]["detail"]


@pytest.mark.skipif(not GCC, reason="gcc not available")
def test_weak_binary_absent_not_unknown(tmp_path):
    b = build(tmp_path, "weak", "-O0", "-U_FORTIFY_SOURCE", "-fno-stack-protector", "-no-pie",
              "-Wl,-z,norelro", "-Wl,-z,execstack")
    assert states(b) == {"nx": "absent", "pie": "absent", "relro": "absent", "canary": "absent",
                         "fortify": "absent"}


@pytest.mark.skipif(not GCC, reason="gcc not available")
def test_static_stripped_says_unknown_not_absent(tmp_path):
    b = build(tmp_path, "st", "-O2", "-static", "-s", "-fno-stack-protector")
    s = states(b)
    assert s["canary"] == "unknown" and s["fortify"] == "unknown"
    has_relro = b"\x52\xe5\x74\x64" in b.read_bytes()[:4096]       # PT_GNU_RELRO in the program headers
    assert s["relro"] == ("present" if has_relro else "n/a")


@pytest.mark.skipif(not GCC, reason="gcc not available")
def test_section_headers_garbage_still_reads_program_headers(tmp_path):
    b = build(tmp_path, "gb", "-O2", "-fstack-protector-all", "-fPIE", "-pie", "-Wl,-z,relro,-z,now")
    raw = bytearray(b.read_bytes())
    raw[0x28:0x30] = (len(raw) - 8).to_bytes(8, "little")        # e_shoff points near the end
    raw[0x3C:0x3E] = (0x7777).to_bytes(2, "little")               # e_shnum garbage
    raw[0x3E:0x40] = (0x6666).to_bytes(2, "little")               # e_shstrndx garbage
    r = eh.check_bytes(bytes(raw))
    assert r is not None and r["section_headers"].startswith("unreadable")
    assert r["canary"]["state"] == "present" and r["pie"]["state"] == "present"


@pytest.mark.skipif(not GCC, reason="gcc not available")
def test_musl_libc_itself_fortify_unknown(tmp_path):
    src = tmp_path / "c.c"
    src.write_text("int f(int x){return x;}")
    out = tmp_path / "libc.so"
    subprocess.run([GCC, "-shared", "-fPIC", "-Wl,-soname,libc.so", str(src), "-o", str(out)], check=True)
    assert states(out)["fortify"] == "unknown"


@pytest.mark.skipif(not GCC, reason="gcc not available")
def test_libc_without_soname_fortify_unknown(tmp_path):
    src = tmp_path / "c.c"
    src.write_text("int __libc_start_main(void){return 0;} int memcpy_like(int x){return x;}")
    out = tmp_path / "libc.so"
    subprocess.run([GCC, "-shared", "-fPIC", "-nostdlib", str(src), "-o", str(out)], check=True)
    assert states(out)["fortify"] == "unknown"


@pytest.mark.skipif(not GCC, reason="gcc not available")
def test_section_headers_destroyed_still_reads_dynamic(tmp_path):
    """sstrip-style firmware binaries: section header table gone, PT_DYNAMIC still there."""
    b = build(tmp_path, "ss", "-O2", "-fstack-protector-all", "-fPIE", "-pie", "-Wl,-z,relro,-z,now")
    raw = bytearray(b.read_bytes())
    raw[0x28:0x30] = b"\0" * 8          # e_shoff (ELF64)
    raw[0x3C:0x40] = b"\0" * 4          # e_shnum, e_shstrndx
    r = eh.check_bytes(bytes(raw))
    assert r["canary"]["state"] == "present" and r["relro"]["detail"].startswith("full")


@pytest.mark.skipif(not GCC, reason="gcc not available")
def test_shared_library_pie_na(tmp_path):
    src = tmp_path / "l.c"
    src.write_text("int f(int x){return x+1;}")
    out = tmp_path / "libl.so"
    subprocess.run([GCC, "-shared", "-fPIC", str(src), "-o", str(out)], check=True)
    assert states(out)["pie"] == "n/a"


def test_sarif_only_absent_is_a_result():
    rows = [{"path": "/bin/x", "kind": "executable", "static": False,
             "nx": {"state": "present", "detail": ""}, "pie": {"state": "absent", "detail": "ET_EXEC"},
             "relro": {"state": "unknown", "detail": ""}, "canary": {"state": "n/a", "detail": ""},
             "fortify": {"state": "unknown", "detail": ""}}]
    from devsecops.plugins import check_sarif
    s = eh.sarif(rows)
    assert [r["ruleId"] for r in s["runs"][0]["results"]] == ["ELF-PIE"]
    assert not check_sarif(s)


def _cert_pem():
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "t")])
    now = datetime.now(timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
         .serial_number(1).not_valid_before(now - timedelta(days=2)).not_valid_after(now - timedelta(days=1))
         .sign(k, hashes.SHA256()))
    key = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return c.public_bytes(serialization.Encoding.PEM), key


def test_certs_inventory_and_header_strings_in_binaries(tmp_path):
    cert, key = _cert_pem()
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/c.pem").write_bytes(cert)
    (tmp_path / "etc/k.pem").write_bytes(key)
    # a TLS library carries the header strings for its own parser, with code in between
    (tmp_path / "libtls.so").write_bytes(b"\x7fELF..-----BEGIN PRIVATE KEY-----\x00\x01\x02code\x00-----END PRIVATE KEY-----")
    r = fw.certs(str(tmp_path))
    assert [c["path"] for c in r["certificates"]] == ["/etc/c.pem"]
    assert r["certificates"][0]["expired"] and r["certificates"][0]["self_signed"]
    assert r["private_keys"] == [{"path": "/etc/k.pem", "type": "PRIVATE KEY"}]
    assert key.split(b"\n")[1].decode() not in str(r)            # value never copied


def test_find_rootfs_and_clean_copy(tmp_path):
    ex = tmp_path / "img_extract" / "part_extract"
    for d in ("bin", "etc", "lib", "usr/lib", "lib/apk/db/scripts.tar.gz_extract"):
        (ex / d).mkdir(parents=True, exist_ok=True)
    (ex / "bin/sh").write_bytes(b"x")
    (ex / "lib/apk/db/scripts.tar.gz_extract/s").write_bytes(b"y")
    os.symlink("sh", ex / "bin/ash")
    r = fw.find_rootfs(str(tmp_path))
    assert r["status"] == "ok" and r["rootfs"] == str(ex)
    c = fw.clean_copy(r["rootfs"], str(tmp_path / "clean"))
    assert c["dropped_nested_extractions"] == ["lib/apk/db/scripts.tar.gz_extract"]
    assert os.readlink(tmp_path / "clean/bin/ash") == "sh"
    assert not (tmp_path / "clean/lib/apk/db/scripts.tar.gz_extract").exists()


def test_find_rootfs_fails_when_nothing_looks_like_root(tmp_path):
    (tmp_path / "a/b").mkdir(parents=True)
    assert fw.find_rootfs(str(tmp_path))["status"] == "failed"
