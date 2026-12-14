"""Source / catalogers / merge / CycloneDX (no compiler needed)."""
import io
import json
import tarfile

from binsbom.catalogers import apk_db, elf_note, version_string
from binsbom.identify import Identification
from binsbom.model import Evidence, Package
from binsbom.pipeline import merge, run
from binsbom.sbom import document
from binsbom.source import open_source

APK = """C:Q1abc=
P:zlib
V:1.3.2-r0
A:x86_64
F:lib
R:libz.so.1

P:musl
V:1.2.5-r4
F:lib
R:ld-musl-x86_64.so.1
"""


def _minimal_elf(extra: bytes = b"") -> bytes:
    # ELF64 header only: enough for the magic check and the string classifiers
    hdr = bytearray(64)
    hdr[:4] = b"\x7fELF"; hdr[4] = 2; hdr[5] = 1; hdr[6] = 1
    return bytes(hdr) + extra


def test_apk_db_parse():
    pkgs = list(apk_db.parse(APK))
    assert [(f["P"], f["V"]) for f, _ in pkgs] == [("zlib", "1.3.2-r0"), ("musl", "1.2.5-r4")]
    assert pkgs[0][1] == ["/lib/libz.so.1"]


def test_elf_note_parse():
    desc = json.dumps({"type": "apk", "name": "noted", "version": "1.0.0"}).encode() + b"\x00"
    note = (len(b"FDO\x00")).to_bytes(4, "little") + len(desc).to_bytes(4, "little") \
        + elf_note.FDO_TYPE.to_bytes(4, "little") + b"FDO\x00" + desc + b"\x00" * (-len(desc) % 4)
    [(owner, ntype, d)] = list(elf_note._notes(note))
    assert owner == b"FDO\x00" and ntype == elf_note.FDO_TYPE and json.loads(d.rstrip(b"\x00"))["name"] == "noted"


def test_version_string_has_no_filename_gate():
    # Syft only runs its openssl classifier on files named openssl
    found = version_string.find(_minimal_elf(b"\x00OpenSSL 3.3.7 4 Jun 2024\x00 Mbed TLS 3.6.0"))
    assert found["openssl"][0] == ["3.3.7"] and found["mbedtls"][0] == ["3.6.0"]


def _fp(versions, known):
    ident = Identification("zlib", versions, "fingerprint", known={v: set() for v in known})
    return Package("zlib", versions, "/x", evidence=[Evidence("fingerprint-cataloger", "binary-analysis", 0.95, "")],
                   metadata={"identification": ident})


def _string(versions):
    return Package("zlib", versions, "/x", evidence=[Evidence("version-string-cataloger", "binary-analysis", 0.3, "")])


def test_merge_intersects_versions():
    [p] = merge([_fp(["1.2.12", "1.2.13"], ["1.2.12", "1.2.13"]), _string(["1.2.13"])])
    assert p.versions == ["1.2.13"] and len(p.evidence) == 2


def test_merge_believes_declared_version_outside_db():
    # an unseen release looks like its nearest neighbour in the DB
    [p] = merge([_string(["1.3.2"]), _fp(["1.3.1"], ["1.3", "1.3.1"])])
    assert p.versions == ["1.3.2"] and p.metadata["notes"]


def test_merge_code_wins_over_contradicting_known_version():
    [p] = merge([_fp(["1.2.11"], ["1.2.11", "1.3"]), _string(["1.3"])])
    assert p.versions == ["1.2.11"] and p.metadata["version_conflict"]


def test_tar_source_and_cyclonedx(tmp_path):
    tar = tmp_path / "fs.tar"
    with tarfile.open(tar, "w") as t:
        for name, data in [("./lib/apk/db/installed", APK.encode()),
                           ("./lib/libz.so.1", _minimal_elf(b"inflate 1.3.2 Copyright 1995-2024 Mark Adler")),
                           ("./bin/sh", _minimal_elf(b"BusyBox v1.36.1 (2024-06-10) multi-call binary"))]:
            info = tarfile.TarInfo(name); info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    sbom = run(open_source(f"tar:{tar}"))
    got = {(p.location, p.name, tuple(p.versions)) for p in sbom.packages}
    assert ("/bin/sh", "busybox", ("1.36.1",)) in got          # found under any file name
    assert ("/lib/libz.so.1", "zlib", ("1.3.2",)) in got
    assert ("/lib/apk/db/installed", "zlib", ("1.3.2",)) in got
    doc = document(sbom)
    assert doc["specVersion"] == "1.6"
    refs = {c["bom-ref"] for c in doc["components"]} | {s["bom-ref"] for c in doc["components"] for s in c.get("components", [])}
    for d in doc["dependencies"]:
        assert d["ref"] in refs and all(x in refs for x in d["dependsOn"])
