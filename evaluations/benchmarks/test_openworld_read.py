"""open-world readers: ELF tables (32/64, LE/BE, four machines), strings, streaming .deb/tar."""
import io
import shutil
import struct
import subprocess
import tarfile

import pytest

from binsbom.openworld import elfread, stream
from binsbom.openworld.elfread import ElfError
from binsbom.openworld.strings import Index, extract, normalise, strings_of

RODATA = b"\0hello open world\n\0short\0bad\x01bytes here\0tail-merged suffix\0unterminated-tail"


def make_elf(bits=64, little=True, machine=62, sections=(), segments=(), shdrs=True,
             shentsize=None, extended=False):
    """sections: (name, type, flags, bytes); segments: (type, flags, section name)."""
    e = "<" if little else ">"
    eh = 52 if bits == 32 else 64
    names = b"\0" + b"".join(n.encode() + b"\0" for n, *_ in sections) + b".shstrtab\0"
    body, placed, off = b"", {}, eh
    for name, _t, _f, blob in sections:
        placed[name] = (off, len(blob))
        body += blob
        off += len(blob)
    shstr_off = off
    body += names
    off += len(names)
    sh_fmt = e + ("IIIIIIIIII" if bits == 32 else "IIQQQQIIQQ")
    ph_fmt = e + ("IIIIIIII" if bits == 32 else "IIQQQQQQ")
    shent = shentsize or struct.calcsize(sh_fmt)
    shtab = b""
    count = len(sections) + 2
    shtab += struct.pack(sh_fmt, 0, 0, 0, 0, 0, count if extended else 0,
                         count - 1 if extended else 0, 0, 0, 0).ljust(shent, b"\0")
    pos = 1
    for name, typ, flags, blob in sections:
        o, n = placed[name]
        shtab += struct.pack(sh_fmt, names.index(name.encode() + b"\0", 1) if name else 0,
                             typ, flags, 0, o, n, 0, 0, 1, 0).ljust(shent, b"\0")
        pos += 1
    shtab += struct.pack(sh_fmt, names.index(b".shstrtab\0"), 3, 0, 0, shstr_off, len(names),
                         0, 0, 1, 0).ljust(shent, b"\0")
    shoff = off if shdrs else 0
    if shdrs:
        body += shtab
        off += len(shtab)
    phoff = off if segments else 0
    for typ, flags, sec in segments:
        o, n = placed[sec]
        if bits == 32:
            body += struct.pack(ph_fmt, typ, o, 0, 0, n, n, flags, 1)
        else:
            body += struct.pack(ph_fmt, typ, flags, o, 0, 0, n, n, 1)
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if little else 2, 1]) + b"\0" * 9
    hfmt = e + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH")
    hdr = ident + struct.pack(hfmt, 2, machine, 1, 0, phoff, shoff, 0, eh,
                              struct.calcsize(ph_fmt), len(segments), shent,
                              0 if extended else (count if shdrs else 0),
                              0xFFFF if extended else (count - 1 if shdrs else 0))
    return hdr + body


SECTIONS = [(".text", 1, 0x6, b"\x90" * 16), (".rodata", 1, 0x2, RODATA),
            (".data.rel.ro", 1, 0x3, b"relro string one\0"), (".bss", 8, 0x3, b"")]


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("little", [True, False])
@pytest.mark.parametrize("machine,name", [(62, "x86_64"), (183, "aarch64"), (40, "arm"), (8, "mips")])
def test_parse_every_class_order_machine(bits, little, machine, name):
    data = make_elf(bits, little, machine, SECTIONS)
    elf = elfread.parse(data)
    assert (elf.bits, elf.little, elf.machine_name) == (bits, little, name)
    assert [s.name for s in elf.sections] == [".text", ".rodata", ".data.rel.ro", ".bss", ".shstrtab"]
    got = strings_of(data, elf)
    assert set(got) == {b"hello open world", b"tail-merged suffix", b"relro string one"}
    assert data[got[b"hello open world"]:].startswith(b"hello open world\n\0")


@pytest.mark.parametrize("bits", [32, 64])
def test_no_section_table_uses_non_exec_load(bits):
    data = make_elf(bits, True, 183, SECTIONS[:2], segments=[(1, 0x5, ".text"), (1, 0x4, ".rodata")],
                    shdrs=False)
    elf = elfread.parse(data)
    assert elf.sections == ()
    assert elfread.string_ranges(elf) == [(elf.segments[1].offset, elf.segments[1].offset + len(RODATA))]
    assert b"hello open world" in strings_of(data, elf)


def test_extended_section_numbering():
    data = make_elf(64, True, 62, SECTIONS, extended=True)
    assert [s.name for s in elfread.parse(data).sections][-1] == ".shstrtab"


@pytest.mark.parametrize("cut", [3, 15, 40, -10])
def test_truncated_elf_raises(cut):
    data = make_elf(64, True, 62, SECTIONS)
    with pytest.raises(ElfError):
        elfread.parse(data[:cut])


def test_bad_header_fields_raise():
    data = bytearray(make_elf(64, True, 62, SECTIONS))
    for i, v in ((4, 3), (5, 0)):
        bad = bytearray(data)
        bad[i] = v
        with pytest.raises(ElfError):
            elfread.parse(bytes(bad))
    with pytest.raises(ElfError):
        elfread.parse(make_elf(64, True, 62, SECTIONS, shentsize=16))
    with pytest.raises(ElfError):
        elfread.parse(b"MZ\0\0" + bytes(60))


def test_section_outside_file_is_dropped():
    data = make_elf(64, True, 62, SECTIONS)
    elf = elfread.parse(data)
    ro = next(s for s in elf.sections if s.name == ".rodata")
    # point .rodata's size past the end of the file
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    idx = [s.name for s in elf.sections].index(".rodata") + 1
    bad = bytearray(data)
    struct.pack_into("<Q", bad, shoff + idx * 64 + 32, len(data))
    elf2 = elfread.parse(bytes(bad))
    assert ".rodata" not in [s.name for s in elf2.sections]
    assert ro.size == len(RODATA)


def test_normalise_rules():
    assert normalise(b"exactly8") == b"exactly8"
    assert normalise(b"seven77") is None
    assert normalise(b"newline!\n") == b"newline!"
    assert normalise(b"two newlines\n\n") is None
    assert normalise(b"tab\tinside ok") == b"tab\tinside ok"
    assert normalise(b"high\xffbyte!") is None


def test_extract_needs_terminator_and_keeps_first_offset():
    data = b"dup string\0dup string\0no terminator here"
    got = extract(data, [(0, len(data))])
    assert got == {b"dup string": 0}


def test_residue_full_and_suffix():
    idx = Index({b"foo bar baz qux": 0, b"completely unexplained": 20, b"exact match!": 50})
    assert idx.residue(set()) == 1.0
    explained = {b"bar baz qux", b"exact match!"}
    whole = len(b"foo bar baz qux") + len(b"completely unexplained") + len(b"exact match!")
    assert idx.covered_bytes(explained) == len(b"bar baz qux") + len(b"exact match!")
    assert idx.residue(explained) == pytest.approx(1 - (11 + 12) / whole)
    assert Index({}).residue({b"anything"}) is None


@pytest.mark.skipif(not shutil.which("gcc"), reason="gcc not available")
def test_real_gcc_binary(tmp_path):
    src = tmp_path / "a.c"
    src.write_text('#include <stdio.h>\nint main(void){ printf("openworld probe banner\\n");'
                   ' fputs("second literal here", stderr); return 0; }\n')
    out = tmp_path / "a.out"
    subprocess.run(["gcc", "-O2", "-o", str(out), str(src)], check=True)
    data = out.read_bytes()
    got = strings_of(data, elfread.parse(data))
    assert b"openworld probe banner" in got and b"second literal here" in got


# --- streaming archives ---------------------------------------------------------

def _tar(files, mode="w:xz", links=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as t:
        for path, blob in files:
            ti = tarfile.TarInfo(path)
            ti.size = len(blob)
            t.addfile(ti, io.BytesIO(blob))
        for path, target, kind in links:
            ti = tarfile.TarInfo(path)
            ti.type, ti.linkname = kind, target
            t.addfile(ti)
    return buf.getvalue()


def _ar(members):
    out = b"!<arch>\n"
    for name, blob in members:
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(blob):<10}".encode() + b"`\n" + blob
        if len(blob) % 2:
            out += b"\n"
    return out


ELF = make_elf(64, True, 62, SECTIONS)


def _deb(data_name="data.tar.xz", data=None):
    data = data if data is not None else _tar(
        [("./usr/bin/tool", ELF), ("./usr/share/doc/x/README", b"doc")],
        links=[("./usr/bin/alias", "tool", tarfile.SYMTYPE), ("./usr/bin/hard", "./usr/bin/tool", tarfile.LNKTYPE)])
    return _ar([("debian-binary", b"2.0\n"), ("control.tar.xz", _tar([("./control", b"Package: x\n")])),
                (data_name, data)])


def test_deb_stream_regular_files_only():
    got = list(stream.tar_files(stream.deb_data(io.BytesIO(_deb())), lambda p: p.startswith("usr/bin/")))
    assert got == [("usr/bin/tool", ELF)]


@pytest.mark.parametrize("mode", ["w", "w:gz", "w:bz2", "w:xz"])
def test_tar_compressions(mode):
    raw = _tar([("pkg-1.0/src/a.c", b'char *s = "x";')], mode=mode)
    assert list(stream.tar_files(io.BytesIO(raw), lambda p: True)) == [("pkg-1.0/src/a.c", b'char *s = "x";')]


def test_zstd_data_member_is_unsupported():
    with pytest.raises(stream.UnsupportedFormat):
        stream.deb_data(io.BytesIO(_deb("data.tar.zst", b"\x28\xb5\x2f\xfd")))


def test_not_ar_and_bad_header():
    with pytest.raises(stream.UnsupportedFormat):
        list(stream.ar_members(io.BytesIO(b"PK\3\4....")))
    with pytest.raises(stream.UnsupportedFormat):
        list(stream.ar_members(io.BytesIO(b"!<arch>\n" + b"x" * 60)))


def test_truncated_ar_member():
    deb = _deb()
    with pytest.raises((EOFError, tarfile.ReadError, stream.UnsupportedFormat)):
        list(stream.tar_files(stream.deb_data(io.BytesIO(deb[:-200])), lambda p: True))


def test_caps():
    raw = _tar([(f"f{i}", b"x" * 100) for i in range(5)], mode="w")
    with pytest.raises(stream.CapExceeded):
        list(stream.tar_files(io.BytesIO(raw), lambda p: True, max_members=3))
    with pytest.raises(stream.CapExceeded):
        list(stream.tar_files(io.BytesIO(raw), lambda p: True, max_member=50))
    with pytest.raises(stream.CapExceeded):
        list(stream.tar_files(io.BytesIO(raw), lambda p: True, max_total=250))
    ticks = iter(range(0, 1000, 100))
    with pytest.raises(stream.CapExceeded):
        list(stream.tar_files(io.BytesIO(raw), lambda p: True, max_seconds=150, clock=lambda: next(ticks)))
