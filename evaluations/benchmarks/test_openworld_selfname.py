"""v2 self-name: DT_SONAME from the dynamic table, with and without a section table."""
import shutil
import struct
import subprocess

import pytest

from binsbom.openworld.selfname import soname, soname_tokens
from test_openworld_read import make_elf


def dyn_elf(bits, little, name=b"libfoo.so.3", shdrs=True, entries=None):
    e = "<" if little else ">"
    fmt = e + ("qQ" if bits == 64 else "iI")
    dynstr = b"\0" + name + b"\0"
    ents = entries if entries is not None else [(14, 1), (5, 0), (10, len(dynstr)), (0, 0)]
    dynamic = b"".join(struct.pack(fmt, t, v) for t, v in ents)
    return make_elf(bits=bits, little=little,
                    sections=[(".dynstr", 3, 0x2, dynstr), (".dynamic", 6, 0x3, dynamic)],
                    segments=[(2, 0x6, ".dynamic"), (1, 0x4, ".dynstr")], shdrs=shdrs)


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("little", [True, False])
@pytest.mark.parametrize("shdrs", [True, False])
def test_soname_every_class_order_with_and_without_sections(bits, little, shdrs):
    assert soname(dyn_elf(bits, little, shdrs=shdrs)) == "libfoo.so.3"


def test_no_soname_tag():
    assert soname(dyn_elf(64, True, entries=[(1, 1), (5, 0), (0, 0)])) is None


def test_bad_offsets_and_bytes_give_none():
    assert soname(dyn_elf(64, True, entries=[(14, 999), (5, 0), (10, 13), (0, 0)])) is None
    assert soname(dyn_elf(64, True, name=b"lib\x01bad.so")) is None
    assert soname(dyn_elf(64, True, shdrs=False, entries=[(14, 1), (5, 0x7000), (0, 0)])) is None
    data = dyn_elf(64, True)
    assert soname(data[:80]) is None
    assert soname(b"not an elf") is None


@pytest.mark.skipif(shutil.which("gcc") is None, reason="needs gcc")
def test_real_shared_library(tmp_path):
    src = tmp_path / "f.c"
    src.write_text("int f(void){return 1;}\n")
    out = tmp_path / "libprobe.so.7.1"
    subprocess.run(["gcc", "-shared", "-fPIC", "-Wl,-soname,libprobe.so.7", "-o", str(out), str(src)],
                   check=True)
    data = out.read_bytes()
    assert soname(data) == "libprobe.so.7"
    if shutil.which("objcopy"):                   # section table gone: PT_DYNAMIC path
        stripped = bytearray(data)
        struct.pack_into("<Q", stripped, 0x28, 0)          # e_shoff
        struct.pack_into("<HH", stripped, 0x3C, 0, 0)      # e_shnum, e_shstrndx
        assert soname(bytes(stripped)) == "libprobe.so.7"


@pytest.mark.parametrize("name,want", [
    ("libfoo.so.3", ["libfoo3", "libfoo-3", "libfoo", "foo"]),
    ("libssl.so.3", ["libssl3", "libssl-3", "libssl", "ssl"]),
    ("libgtk-3.so.0", ["libgtk-3-0", "libgtk3-0", "libgtk0", "libgtk-0", "libgtk3", "libgtk-3", "libgtk", "gtk"]),
    ("libz.so.1.2.13", ["libz1", "libz-1", "libz", "z"]),
    ("foo.so", ["foo"]),
    ("not-a-soname", []),
])
def test_soname_tokens(name, want):
    assert soname_tokens(name) == want
