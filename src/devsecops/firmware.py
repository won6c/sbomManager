"""Firmware helpers for the static slice: pick the root file system out of an unblob extraction,
inventory certificates and keys, and roll the per-tool outputs up into one summary.

Nothing here executes anything from the firmware.

find_rootfs  unblob writes every carved chunk next to an `<name>_extract/` directory, recursively.
             The root file system is the extracted directory that looks most like `/`
             (bin, sbin, etc, lib, usr, ...). Ties and near-ties are reported, not silently broken.
clean_copy   Recursive extraction also unpacks archives *inside* the root file system
             (e.g. /lib/apk/db/scripts.tar.gz_extract/), which would be scanned twice and as files
             the device never has. The copy drops every `*_extract` directory below the root.
certs        PEM/DER certificates are not secrets: they go to an inventory (subject, issuer, expiry,
             self-signed). Private keys are reported by path and type only; the value is never read
             out. Public keys are listed as such.
"""
from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

from . import labels as L
from .cdx import prop
from .jsonio import write_json, write_text

ROOT_DIRS = ("bin", "sbin", "etc", "lib", "usr", "var", "dev", "proc", "sys", "tmp", "root", "www")


def find_rootfs(extract_dir: str) -> dict:
    cands = []
    for dirpath, dirnames, _ in os.walk(extract_dir):
        names = set(dirnames)
        score = sum(d in names for d in ROOT_DIRS)
        if score >= 3 and ("etc" in names) and ({"bin", "sbin", "usr"} & names):
            n_files = sum(len(f) for _, _, f in os.walk(dirpath))
            cands.append({"path": dirpath, "score": score, "files": n_files})
        # do not descend into a found root's own subtrees looking for more roots
        dirnames[:] = [d for d in dirnames if not (score >= 3 and d in ROOT_DIRS)]
    cands.sort(key=lambda c: (c["score"], c["files"]), reverse=True)
    if not cands:
        return {"status": "failed", "reason": "no directory looks like a root file system", "candidates": []}
    best = cands[0]
    ambiguous = [c for c in cands[1:] if c["score"] == best["score"] and c["files"] > best["files"] * 0.5]
    return {"status": "ok", "rootfs": best["path"], "candidates": cands[:5],
            "ambiguous": bool(ambiguous)}


def clean_copy(rootfs: str, dest: str) -> dict:
    """Copy the root file system without unblob's nested `*_extract` directories. Symlinks are copied as
    links (never followed), special files are skipped."""
    dropped = []
    src = Path(rootfs)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    for dirpath, dirnames, files in os.walk(rootfs, followlinks=False):
        rel = Path(dirpath).relative_to(src)
        keep = []
        for d in dirnames:
            if d.endswith("_extract"):
                dropped.append(str(rel / d))
            else:
                keep.append(d)
        dirnames[:] = keep
        out = Path(dest) / rel
        out.mkdir(parents=True, exist_ok=True)
        for d in keep:  # symlinked directories are not descended by os.walk; copy the link itself
            p = Path(dirpath) / d
            if p.is_symlink():
                os.symlink(os.readlink(p), out / d)
        for f in files:
            p = Path(dirpath) / f
            if p.is_symlink():
                os.symlink(os.readlink(p), out / f)
            elif p.is_file():
                shutil.copy2(p, out / f)
    return {"dropped_nested_extractions": dropped}


def _pem_blocks(raw: bytes):
    start = 0
    while True:
        i = raw.find(b"-----BEGIN ", start)
        if i < 0:
            return
        j = raw.find(b"-----", i + 11)
        k = raw.find(b"-----END ", j)
        e = raw.find(b"-----", k + 9)
        if j < 0 or k < 0 or e < 0:
            return
        yield raw[i + 11:j].decode("ascii", "replace"), raw[i:e + 5]
        start = e + 5


_B64 = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n")


def _is_real_block(block: bytes) -> bool:
    """A PEM block with a base64 body that decodes to DER (SEQUENCE). Rules out header strings that a
    TLS library carries for its own parser (e.g. libmbedcrypto's "-----BEGIN PRIVATE KEY-----" ... code)."""
    import base64
    try:
        head_end = block.index(b"\n") + 1
        body = block[head_end:block.rindex(b"-----END ")]
    except ValueError:
        return False
    lines = [l for l in body.split(b"\n") if l.strip() and b":" not in l]   # skip Proc-Type/DEK-Info headers
    body = b"".join(l.strip() for l in lines)
    if len(body) < 64 or not set(body) <= _B64:
        return False
    try:
        der = base64.b64decode(body, validate=True)
    except ValueError:
        return False
    return der[:1] == b"\x30"


def certs(root: str, max_size: int = 2 << 20) -> dict:
    from cryptography import x509
    certs_out, private_keys, public_keys = [], [], []
    now = datetime.now(timezone.utc)
    for dirpath, _, files in os.walk(root, followlinks=False):
        for name in files:
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file() or p.stat().st_size > max_size:
                continue
            try:
                raw = p.read_bytes()
            except OSError:
                continue
            if b"-----BEGIN " not in raw:
                continue
            rel = "/" + str(p.relative_to(root))
            for label, block in _pem_blocks(raw):
                if not _is_real_block(block):
                    continue
                if label == "CERTIFICATE":
                    try:
                        import warnings
                        with warnings.catch_warnings():
                            warnings.simplefilter("ignore")   # negative serials in old CA roots
                            c = x509.load_pem_x509_certificate(block)
                    except ValueError:
                        continue
                    exp = c.not_valid_after_utc
                    certs_out.append({"path": rel, "subject": c.subject.rfc4514_string(),
                                      "issuer": c.issuer.rfc4514_string(),
                                      "not_after": exp.isoformat(), "expired": exp < now,
                                      "self_signed": c.subject == c.issuer})
                elif "PRIVATE KEY" in label:
                    private_keys.append({"path": rel, "type": label})        # value never copied
                elif "PUBLIC KEY" in label:
                    public_keys.append({"path": rel, "type": label})
    bundles = {}
    for c in certs_out:
        bundles[c["path"]] = bundles.get(c["path"], 0) + 1
    return {"certificates": certs_out, "certificate_files": bundles,
            "private_keys": private_keys, "public_keys": public_keys}


def summary(out_dir: str) -> str:
    """Roll-up markdown from whatever the slice produced; missing steps are shown as not run."""
    o = Path(out_dir)

    def load(n):
        p = o / n
        return json.loads(p.read_text()) if p.exists() else None

    status = load("status.json") or {}
    lines = ["## Firmware static analysis", ""]
    lines.append("| step | status |")
    lines.append("|---|---|")
    for step, st in status.get("steps", {}).items():
        lines.append(f"| {step} | {st} |")
    sb = load("artifact.cdx.json")
    if sb:
        comps = sb.get("components", [])
        presence = [c for c in comps if prop(c, L.P_ORIGIN) == L.ORIGIN_PRESENCE]
        lines += ["", f"**Inventory:** {len(comps)} components ({len(presence)} static libraries found only "
                  "inside ELF files, no version)"]
        for c in presence:
            loc = next((x.get("location") for x in c.get("evidence", {}).get("occurrences", [])), "?")
            lines.append(f"- `{c.get('name')}` in `{loc}`")
    gate = load("gate.json")
    if gate:
        cov = gate.get("coverage") or {}
        cpe_only = sum(1 for b in gate["block"] + gate["warn"] if b.get("basis"))
        lines += ["", f"**Vulnerability matches (Grype):** Critical/High {len(gate['block'])}, other {len(gate['warn'])}"
                  + (f" — {cpe_only} are upstream CPE matches on a distro without an advisory feed "
                     "(potential; backport status unknown)" if cpe_only else "")
                  + (f"; not assessed {cov['not_assessed']['count']}, coverage unknown {cov['coverage_unknown']['count']}"
                     if cov else "")]
    hp = o / "hardening.md"
    if hp.exists():
        lines += ["", hp.read_text().replace("### ", "**", 1).replace("\n", "**\n", 1)]
    cr = load("certs.json")
    if cr:
        exp = sum(c["expired"] for c in cr["certificates"])
        lines += ["", f"**Certificates:** {len(cr['certificates'])} in {len(cr['certificate_files'])} files "
                  f"({exp} expired) · private keys {len(cr['private_keys'])} · public keys {len(cr['public_keys'])}"]
        lines += [f"- private key: `{k['path']}` ({k['type']})" for k in cr["private_keys"]]
    cb = load("cbom.cdx.json")
    if cb:
        lines += ["", "**Cryptographic constants (experimental, not measured):** constant tables present; "
                  "says nothing about use, key length or mode. Tables generated at run time, AES T-tables and "
                  "hardware AES are not visible."]
        for c in cb.get("components", []):
            files = sorted({o["location"] for o in c["evidence"]["occurrences"]})
            lines.append(f"- {c['name']}: {len(files)} files ({', '.join(files[:4])}{' …' if len(files) > 4 else ''})")
    gl = load("gitleaks.sarif")
    if gl:
        n = sum(len(r.get("results", [])) for r in gl.get("runs", []))
        lines += ["", f"**Secrets (Gitleaks, values redacted):** {n}"]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="devsecops.firmware")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a1 = sub.add_parser("rootfs"); a1.add_argument("extract_dir"); a1.add_argument("--clean-to", required=True)
    a1.add_argument("--out", required=True)
    a2 = sub.add_parser("certs"); a2.add_argument("root"); a2.add_argument("--out", required=True)
    a3 = sub.add_parser("summary"); a3.add_argument("out_dir"); a3.add_argument("--markdown", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "rootfs":
        r = find_rootfs(a.extract_dir)
        if r["status"] == "ok":
            r.update(clean_copy(r["rootfs"], a.clean_to))
        write_json(a.out, r)
        print(json.dumps({k: r[k] for k in ("status", "rootfs", "ambiguous") if k in r}))
        return 0 if r["status"] == "ok" else 1
    if a.cmd == "certs":
        r = certs(a.root)
        write_json(a.out, r)
        print(f"certificates {len(r['certificates'])}, private keys {len(r['private_keys'])}, "
              f"public keys {len(r['public_keys'])}")
        return 0
    md = summary(a.out_dir)
    write_text(a.markdown, md)
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
