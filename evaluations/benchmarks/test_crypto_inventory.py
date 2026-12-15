"""The constant tables must be the real ones: AES/SHA-256 against published values, DES by running a
minimal DES with these S-boxes against the FIPS 81 / classic test vector."""
import json
import struct

import pytest

from devsecops import crypto_inventory as ci

IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
      64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
      37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
      34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3,
       60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
       29, 21, 13, 5, 28, 20, 12, 4]
PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
       41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]


def perm(v, table, n):
    return sum(((v >> (n - t)) & 1) << (len(table) - 1 - i) for i, t in enumerate(table))


def des_encrypt(key, block):
    k = perm(key, PC1, 64)
    c, d = k >> 28, k & 0xFFFFFFF
    subkeys = []
    for s in SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        subkeys.append(perm((c << 28) | d, PC2, 56))
    boxes = ci.DES_BOXES
    b = perm(block, IP, 64)
    l, r = b >> 32, b & 0xFFFFFFFF
    for sk in subkeys:
        x = perm(r, E, 32) ^ sk
        out = 0
        for i in range(8):
            six = (x >> (42 - 6 * i)) & 0x3F
            row = ((six >> 4) & 2) | (six & 1)
            col = (six >> 1) & 0xF
            out = (out << 4) | boxes[i][row * 16 + col]
        l, r = r, l ^ perm(out, P, 32)
    return perm((r << 32) | l, FP, 64)


def test_des_sboxes_are_fips():
    assert des_encrypt(0x133457799BBCDFF1, 0x0123456789ABCDEF) == 0x85E813540F0AB405
    for box in ci.DES_BOXES:                                   # every row is a permutation of 0..15
        for r in range(4):
            assert sorted(box[r * 16:(r + 1) * 16]) == list(range(16))


def _openssl_des(key: int, blocks: bytes) -> bytes | None:
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        return None
    p = subprocess.run(["openssl", "enc", "-des-ecb", "-nopad", "-K", f"{key:016x}", "-provider", "legacy",
                        "-provider", "default"], input=blocks, capture_output=True)
    return p.stdout if p.returncode == 0 and len(p.stdout) == len(blocks) else None


def test_des_matches_openssl_on_random_vectors():
    """One vector does not touch every S-box entry; 1000 random blocks x 8 keys do (by a wide margin)."""
    import random
    rng = random.Random(46)
    for _ in range(8):
        key = rng.getrandbits(64)
        blocks = rng.randbytes(8 * 1000)
        ref = _openssl_des(key, blocks)
        if ref is None:
            pytest.skip("openssl with the legacy provider not available")
        mine = b"".join(des_encrypt(key, int.from_bytes(blocks[i:i + 8], "big")).to_bytes(8, "big")
                        for i in range(0, len(blocks), 8))
        assert mine == ref


def test_aes_and_sha256_constants():
    assert ci.AES_SBOX[:4] == bytes([0x63, 0x7C, 0x77, 0x7B]) and ci.AES_SBOX[0xFF] == 0x16
    assert ci.AES_INV_SBOX[:4] == bytes([0x52, 0x09, 0x6A, 0xD5])
    assert ci.SHA256_K[0] == 0x428A2F98 and ci.SHA256_K[63] == 0xC67178F2


def test_scan_finds_tables_and_reports_presence_only(tmp_path):
    blob = (b"\x7fELF" + b"\0" * 100 + ci.AES_SBOX + b"\1" * 7 + struct.pack("<64I", *ci.SHA256_K)
            + b"".join(ci.DES_BOXES[:5]))
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/x").write_bytes(blob)
    (tmp_path / "bin/notelf").write_bytes(ci.AES_SBOX)
    rows = ci.scan_dir(str(tmp_path))
    assert {r["table"] for r in rows} == {"AES S-box", "SHA-256 K (little-endian)", "DES S-boxes (5/8)"}
    comps = ci.components(rows)
    assert {c["name"] for c in comps} == {"aes", "sha-256", "des"}
    assert all(c["type"] == "cryptographic-asset" for c in comps)


def test_too_few_des_boxes_not_reported():
    assert ci.scan_bytes(b"".join(ci.DES_BOXES[:3])) == []


def test_cbom_validates_against_cyclonedx_schema(tmp_path):
    from devsecops.plugins import check_cyclonedx
    (tmp_path / "x").write_bytes(b"\x7fELF" + ci.AES_SBOX)
    out = tmp_path / "cbom.json"
    ci.main([str(tmp_path), "--out", str(out)])
    assert not check_cyclonedx(json.loads(out.read_text()))
