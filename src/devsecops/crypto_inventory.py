"""Cryptographic inventory (CBOM) prototype — EXPERIMENTAL, not measured.

Finds well-known constant tables in binaries and reports them as CycloneDX `cryptographic-asset`
components with the matching table and offset as evidence. It claims only "this table is in the
file", never "this algorithm is used", nor key length or mode.

Tables (generated here from their definitions, not typed in):
  AES      forward S-box and inverse S-box, 256 bytes each
  DES      the eight S-boxes, one byte per entry, 64 bytes per box in row-major order; reported
           when at least 4 of the 8 boxes are present
  SHA-256  the 64 round constants K as 32-bit words, little- and big-endian

What this cannot see, by construction:
  - tables generated at run time (mbed TLS builds its AES tables at start-up unless
    MBEDTLS_AES_ROM_TABLES is set; OpenSSL's are compiled in)
  - AES-NI / ARMv8 Crypto Extension code paths, bitsliced implementations
  - word-wise tables (AES T-tables) and any other layout or endianness than the ones above
  - constants the compiler folded into instructions
"""
from __future__ import annotations

import os
import struct
from pathlib import Path

from . import labels as L
from .jsonio import write_json


def _aes_sboxes() -> tuple[bytes, bytes]:
    def mul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = ((a << 1) ^ 0x11B) if a & 0x80 else (a << 1)
            b >>= 1
        return r
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if mul(x, y) == 1:
                inv[x] = y
                break
    sbox = bytearray(256)
    for x in range(256):
        b = inv[x]
        s = b
        for i in range(1, 5):
            s ^= ((b << i) | (b >> (8 - i))) & 0xFF
        sbox[x] = s ^ 0x63
    isbox = bytearray(256)
    for i, v in enumerate(sbox):
        isbox[v] = i
    return bytes(sbox), bytes(isbox)


def _sha256_k() -> list[int]:
    primes, n = [], 2
    while len(primes) < 64:
        if all(n % p for p in primes if p * p <= n):
            primes.append(n)
        n += 1

    def icbrt(v):                      # integer cube root, exact
        x = int(round(v ** (1 / 3)))
        while x ** 3 > v:
            x -= 1
        while (x + 1) ** 3 <= v:
            x += 1
        return x
    # frac(cbrt(p)) * 2^32 = cbrt(p * 2^96) mod 2^32
    return [icbrt(p << 96) & 0xFFFFFFFF for p in primes]


# FIPS 46-3 S-boxes, row-major (row = outer bits, column = inner 4 bits)
DES_S = [
    "e4d12fb83a6c5907 0f74e2d1a6cb9538 41e8d62bfc973a50 fc8249175b3ea06d",
    "f18e6b34972dc05a 3d47f28ec01a69b5 0e7ba4d158c6932f d8a13f42b67c05e9",
    "a09e63f51dc7b428 d709346a285ecbf1 d6498f30b12c5ae7 1ad069874fe3b52c",
    "7de3069a1285bc4f d8b56f03472c1ae9 a690cb7df13e5284 3f06a1d8945bc72e",
    "2c417ab6853fd0e9 eb2c47d150fa3986 421bad78f9c5630e b8c71e2d6f09a453",
    "c1af92680d34e75b af427c9561de0b38 9ef528c3704a1db6 432c95fabe17608d",
    "4b2ef08d3c975a61 d0b7491ae35c2f86 14bdc37eaf680592 6bd814a7950fe23c",
    "d2846fb1a93e50c7 1fd8a374c56b0e92 7b419ce206adf358 21e74a8dfc90356b",
]


def _des_boxes() -> list[bytes]:
    return [bytes(int(c, 16) for c in row.replace(" ", "")) for row in DES_S]


AES_SBOX, AES_INV_SBOX = _aes_sboxes()
SHA256_K = _sha256_k()
SIGS = {
    "AES S-box": ("aes", [AES_SBOX]),
    "AES inverse S-box": ("aes", [AES_INV_SBOX]),
    "SHA-256 K (little-endian)": ("sha-256", [struct.pack("<64I", *SHA256_K)]),
    "SHA-256 K (big-endian)": ("sha-256", [struct.pack(">64I", *SHA256_K)]),
}
DES_BOXES = _des_boxes()
DES_MIN_BOXES = 4


def scan_bytes(raw: bytes) -> list[dict]:
    hits = []
    for name, (alg, tables) in SIGS.items():
        for t in tables:
            off = raw.find(t)
            if off >= 0:
                hits.append({"algorithm": alg, "table": name, "offset": off})
    found = [(i, raw.find(b)) for i, b in enumerate(DES_BOXES)]
    found = [(i, o) for i, o in found if o >= 0]
    if len(found) >= DES_MIN_BOXES:
        hits.append({"algorithm": "des", "table": f"DES S-boxes ({len(found)}/8)",
                     "offset": min(o for _, o in found)})
    return hits


def scan_dir(root: str, max_size: int = 64 << 20) -> list[dict]:
    rows = []
    for dirpath, _, files in os.walk(root, followlinks=False):
        for f in files:
            p = Path(dirpath) / f
            if p.is_symlink() or not p.is_file() or p.stat().st_size > max_size:
                continue
            try:
                with open(p, "rb") as fh:
                    if fh.read(4) != b"\x7fELF":
                        continue
                    raw = b"\x7fELF" + fh.read()
            except OSError:
                continue
            for h in scan_bytes(raw):
                rows.append({"path": "/" + str(p.relative_to(root)), **h})
    return sorted(rows, key=lambda r: (r["path"], r["offset"]))


def components(rows: list[dict]) -> list[dict]:
    """One cryptographic-asset per algorithm, with every (file, table, offset) as an occurrence."""
    by_alg: dict[str, list] = {}
    for r in rows:
        by_alg.setdefault(r["algorithm"], []).append(r)
    out = []
    for alg, rs in sorted(by_alg.items()):
        out.append({
            "type": "cryptographic-asset", "name": alg, "bom-ref": f"crypto:{alg}",
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"primitive": "block-cipher" if alg in ("aes", "des")
                                                         else "hash"}},
            "evidence": {"occurrences": [{"location": r["path"], "offset": r["offset"],
                                          "additionalContext": r["table"]} for r in rs]},
            "properties": [{"name": L.P_ORIGIN, "value": L.ORIGIN_CRYPTO},
                           {"name": L.NS + "claim", "value": "constant table present; use, key length and mode not determined"},
                           {"name": L.NS + "status", "value": "experimental"}],
        })
    return out


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="devsecops.crypto_inventory")
    ap.add_argument("root")
    ap.add_argument("--out", required=True, help="CycloneDX 1.6 JSON with cryptographic-asset components")
    a = ap.parse_args(argv)
    rows = scan_dir(a.root)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"tools": {"components": [{"type": "application", "name": "devsecops-crypto-inventory",
                                                  "version": "0-experimental"}]}},
           "components": components(rows)}
    write_json(a.out, bom)
    for c in bom["components"]:
        files = sorted({o["location"] for o in c["evidence"]["occurrences"]})
        print(f"{c['name']}: {len(files)} files — " + ", ".join(files[:6]) + (" …" if len(files) > 6 else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
