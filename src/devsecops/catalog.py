"""Package catalog of a root file system, written without Syft, plus a check that the files on
disk are the bytes the package database says were installed.

Catalogers (read-only, from a dir:/tar: source; tar members are never extracted):
  dpkg    /var/lib/dpkg/status and the distroless /var/lib/dpkg/status.d/*
  apk     /lib/apk/db/installed
  python  */site-packages/*.dist-info/METADATA and *.egg-info/PKG-INFO
PURLs use Syft's form (pkg:deb/debian/NAME@VER?arch=..&distro=debian-12.x&upstream=SRC[@SRCVER]) so
the two catalogs can be compared and either one fed to a matcher.

Integrity (--verify): Syft and Trivy trust the package database. Here every file the database lists
with a checksum is compared with the file on disk:
  dpkg    info/<pkg>[:<arch>].md5sums (MD5), conffiles skipped (admins edit them by design),
          dpkg-divert honoured, merged-/usr symlinks followed, paths excluded by
          /etc/dpkg/dpkg.cfg.d path-exclude (slim images drop docs that way) counted as excluded
  apk     Z: Q1<base64 sha1> after each R: entry (for a symlink: sha1 of its target text, as apk does);
          a changed file under /etc is "config-changed" (apk keeps no conffile list)
  python  RECORD sha256 entries
Files the container runtime writes (/etc/hostname, /etc/hosts, /etc/resolv.conf, /etc/mtab) are skipped.
Per package: verified / modified / config-changed / incomplete (missing files) / not-checked.
"modified" means bytes differ from what the package shipped: the version claim of that package is then
not supported by the files.
This is a report; it changes no gate verdict.

Cross-check only: this catalog is not an input to merge.py. merge.py strips every devsecops:* property
from its input and derives provenance from Syft's cataloger names, so a catalog fed there would come
out as provenance "unknown" (warn-only) and weaken the gate.
"""
from __future__ import annotations

import base64
import csv
import fnmatch
import hashlib
import re
import sys
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from urllib.parse import quote

from . import labels as L

P_INTEGRITY = L.NS + "integrity"
P_INTEGRITY_DETAIL = L.NS + "integrity:detail"
P_FOUND_BY = L.NS + "catalog:found_by"
P_DB_STATUS = L.NS + "catalog:db_status"

STATUS_D_COMPANIONS = (".md5sums", ".list", ".conffiles")   # next to a status.d stanza; names may hold dots
DPKG_ACTIVE = {"installed", "half-configured", "unpacked", "half-installed", "triggers-awaited",
               "triggers-pending"}             # third word of Status: files are (partly) on disk


@dataclass
class Pkg:
    ecosystem: str                     # deb | apk | pypi
    name: str
    version: str
    arch: str = ""
    source: str = ""
    source_version: str = ""
    db_status: str = ""
    db_path: str = ""
    licenses: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)                    # paths the database lists
    checksums: dict[str, tuple[str, str]] = field(default_factory=dict)  # path -> (algo, digest)
    conffiles: set[str] = field(default_factory=set)
    integrity: dict | None = None


# ------------------------------------------------------------------ helpers

def _text(res, path: str) -> str | None:
    p = res.resolve(path) if hasattr(res, "resolve") else path
    f = res.by_path(p) if p else None
    return f.read().decode("utf-8", "replace") if f else None


def _stanzas(text: str):
    """RFC822-like paragraphs separated by blank lines; continuation lines start with a space."""
    for block in re.split(r"\n\s*\n", text):
        fields: dict[str, str] = {}
        key = None
        for line in block.splitlines():
            if line[:1] in (" ", "\t") and key:
                fields[key] += "\n" + line.strip()
            elif ":" in line:
                key, _, val = line.partition(":")
                key = key.strip()
                fields[key] = val.strip()
        if fields:
            yield fields


def os_release(res) -> dict[str, str]:
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        t = _text(res, p)
        if t:
            out = {}
            for line in t.splitlines():
                k, sep, v = line.partition("=")
                if sep:
                    out[k.strip()] = v.strip().strip('"').strip("'")
            if out.get("ID") == "debian":
                dv = (_text(res, "/etc/debian_version") or "").strip()
                if re.fullmatch(r"\d+(\.\d+)*", dv):
                    out["VERSION_ID"] = dv           # 12.15, as Syft writes it: the point release
            return out
    return {}


# ------------------------------------------------------------------ dpkg

_SOURCE = re.compile(r"^(\S+)(?:\s+\((\S+)\))?$")


def _dpkg_pkg(f: dict, db_path: str) -> Pkg | None:
    name, ver = f.get("Package"), f.get("Version")
    if not name or not ver:
        return None
    words = f.get("Status", "install ok installed").split()
    state = words[2] if len(words) == 3 else "installed"     # status.d stanzas may carry no Status
    if state not in DPKG_ACTIVE:
        return None                                          # config-files, not-installed: no files
    src, srcver = name, ""
    m = _SOURCE.match(f.get("Source", ""))
    if m:
        src, srcver = m.group(1), m.group(2) or ""
    conf = {line.split()[0] for line in f.get("Conffiles", "").splitlines() if line.strip()}
    return Pkg("deb", name, ver, f.get("Architecture", ""), src, srcver, " ".join(words), db_path,
               conffiles=conf)


def _dpkg_info(res, base: str, p: Pkg, ext: str) -> str | None:
    """info/<pkg>.<ext> or, for Multi-Arch: same packages, info/<pkg>:<arch>.<ext>."""
    for n in (f"{p.name}:{p.arch}", p.name):
        t = _text(res, f"{base}/{n}.{ext}")
        if t is not None:
            return t
    return None


def dpkg(res) -> list[Pkg]:
    out: list[Pkg] = []
    status = _text(res, "/var/lib/dpkg/status")
    if status:
        for f in _stanzas(status):
            p = _dpkg_pkg(f, "/var/lib/dpkg/status")
            if p:
                lst = _dpkg_info(res, "/var/lib/dpkg/info", p, "list")
                p.files = [x for x in (lst or "").splitlines() if x and x != "/."]
                for line in (_dpkg_info(res, "/var/lib/dpkg/info", p, "md5sums") or "").splitlines():
                    digest, _, path = line.partition("  ")
                    if path:
                        p.checksums["/" + path.lstrip("/")] = ("md5", digest.strip())
                for line in (_dpkg_info(res, "/var/lib/dpkg/info", p, "conffiles") or "").splitlines():
                    if line.strip():
                        p.conffiles.add(line.split()[0])
                out.append(p)
    # distroless: one file per package, md5sums next to it
    for fr in res:
        path = fr.location.path
        if path.startswith("/var/lib/dpkg/status.d/") and not path.endswith(STATUS_D_COMPANIONS):
            for f in _stanzas(fr.read().decode("utf-8", "replace")):
                p = _dpkg_pkg(f, path)
                if p:
                    for line in (_text(res, path + ".md5sums") or "").splitlines():
                        digest, _, fp = line.partition("  ")
                        if fp:
                            p.checksums["/" + fp.lstrip("/")] = ("md5", digest.strip())
                    p.files = sorted(p.checksums)
                    out.append(p)
    return out


# ------------------------------------------------------------------ apk

def apk(res) -> list[Pkg]:
    text = _text(res, "/lib/apk/db/installed")
    if not text:
        return []
    out = []
    for block in re.split(r"\n\s*\n", text):
        p, cur_dir, last_file = None, "", None
        for line in block.splitlines():
            k, _, v = line.partition(":")
            if k == "P":
                p = Pkg("apk", v, "", db_path="/lib/apk/db/installed")
            elif p is None:
                continue
            elif k == "V":
                p.version = v
            elif k == "A":
                p.arch = v
            elif k == "o":
                p.source = v
            elif k == "L":
                p.licenses = [v] if v else []
            elif k == "F":
                cur_dir = v
            elif k == "R":
                last_file = f"/{cur_dir}/{v}" if cur_dir else f"/{v}"
                p.files.append(last_file)
            elif k == "Z" and last_file and v.startswith("Q1"):
                try:
                    digest = base64.b64decode(v[2:]).hex()
                except ValueError:
                    digest = ""                  # unreadable checksum: matches no file, so never "verified"
                p.checksums[last_file] = ("sha1", digest)
        if p and p.version:
            out.append(p)
    return out


# ------------------------------------------------------------------ python

def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def python(res) -> list[Pkg]:
    out = []
    for fr in res:
        path = fr.location.path
        if not (path.endswith(".dist-info/METADATA") or path.endswith(".egg-info/PKG-INFO")):
            continue
        meta = next(_stanzas(fr.read().decode("utf-8", "replace").split("\n\n", 1)[0]), {})
        if not meta.get("Name") or not meta.get("Version"):
            continue
        p = Pkg("pypi", meta["Name"], meta["Version"], db_path=path,
                licenses=[meta["License"]] if meta.get("License") and len(meta["License"]) < 80 else [])
        record = _text(res, path.rsplit("/", 1)[0] + "/RECORD")
        site = str(PurePosixPath(path).parent.parent)
        for parts in csv.reader((record or "").splitlines()):      # RECORD is CSV: paths may be quoted
            if len(parts) != 3:
                continue
            rel, h, _ = parts
            full = str(PurePosixPath(site, rel)) if not rel.startswith("/") else rel
            p.files.append(full)
            if h.startswith("sha256="):
                b = h[7:] + "=" * (-len(h[7:]) % 4)
                p.checksums[full] = ("sha256", base64.urlsafe_b64decode(b).hex())
        out.append(p)
    return out


# ------------------------------------------------------------------ integrity

def _dpkg_cfg(res) -> tuple[list[str], list[str]]:
    exc, inc = [], []
    for fr in res:
        if fr.location.path.startswith("/etc/dpkg/dpkg.cfg.d/") or fr.location.path == "/etc/dpkg/dpkg.cfg":
            for line in fr.read().decode("utf-8", "replace").splitlines():
                w = line.split(None, 1)
                if len(w) == 2 and w[0] == "path-exclude":
                    exc.append(w[1].strip())
                elif len(w) == 2 and w[0] == "path-include":
                    inc.append(w[1].strip())
    return exc, inc


def _diversions(res) -> dict[str, str]:
    t = _text(res, "/var/lib/dpkg/diversions") or ""
    lines = t.splitlines()
    return {lines[i]: lines[i + 1] for i in range(0, len(lines) - 2, 3)}


# Written by the container runtime (docker create/export), not by the image: never package bytes.
RUNTIME_FILES = {"/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/etc/mtab"}


def _actual(res, path: str, algo: str) -> str | None:
    """Digest of what is at path, as the package database would have computed it: apk hashes a
    symlink's target text; dpkg and RECORD only list regular files (followed through symlinked dirs)."""
    h = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256}[algo]
    link = res.resolve(path, follow_last=False)
    if link is not None and link in res.links and algo == "sha1":
        return h(res.links[link].encode()).hexdigest()
    real = res.resolve(path)
    return h(res.by_path(real).read()).hexdigest() if real else None


def unchanged_os_files(res, paths: set[str]) -> dict[str, str]:
    """Which of these files an OS package installed and nobody changed since: {path: "deb:zlib1g 1:1.2.13"}.
    The package database must list the file and its checksum must match the bytes on disk. A replaced file, one
    without a checksum, and Python packages (a wheel may bundle anything) are left out."""
    out: dict[str, str] = {}
    div = _diversions(res)
    for p in dpkg(res) + apk(res):
        for listed, (algo, digest) in p.checksums.items():
            at = res.resolve(div.get(listed, listed), follow_last=False)
            if at in paths and at not in out and at not in res.links and _actual(res, at, algo) == digest.lower():
                out[at] = f"{p.ecosystem}:{p.name} {p.version}"
    return out


def _upstream(version: str) -> str:
    """1:1.2.13.dfsg-1+deb12u1 -> 1.2.13 (epoch, revision and repack suffixes dropped); apk 1.3.1-r0 -> 1.3.1."""
    v = version.split(":", 1)[-1].rsplit("-", 1)[0]
    return re.split(r"[+~]|\.dfsg|\.ds|_", v, maxsplit=1)[0]


def _replaced_with(res, path: str, p: Pkg) -> list[dict]:
    """For a modified ELF file: which library release its version strings name now (presence's hint
    patterns: zlib, expat, mbedtls). "differs": the package's own library (pre-registered table) now names
    another release; None when the string belongs to a different library linked into the file."""
    import json
    from pathlib import Path

    from .presence import _patterns, version_hint
    table = json.loads((Path(__file__).with_name("source_to_presence.json")).read_text())
    own = table.get(p.source or p.name) or (p.source or p.name)      # the package's own library, if any
    real = res.resolve(path)
    data = res.by_path(real).read() if real else b""
    if not data.startswith(b"\x7fELF"):
        return []
    out = []
    for lib in _patterns():
        h = version_hint(data, lib)
        if h["status"] == "hint":
            pkg_up = _upstream(p.source_version or p.version)
            same = lib == own                                    # compare only with the package's own library
            out.append({"path": path, "library": lib, "file_says": h["version"], "package_upstream": pkg_up,
                        "differs": (not (pkg_up == h["version"] or pkg_up.startswith(h["version"] + ".")))
                        if same else None})
    return out


def verify(res, pkgs: list[Pkg]) -> None:
    exc, inc = _dpkg_cfg(res)
    div = _diversions(res)
    for p in pkgs:
        r = {"verified": 0, "modified": [], "config_changed": [], "missing": [], "excluded": 0,
             "skipped_conffiles": 0, "runtime": 0}
        for path, (algo, digest) in sorted(p.checksums.items()):
            if path in p.conffiles:
                r["skipped_conffiles"] += 1
                continue
            if path in RUNTIME_FILES:
                r["runtime"] += 1
                continue
            got = _actual(res, div.get(path, path), algo)
            if got is None:
                # dpkg calls fnmatch(3) with no flags: "*" also matches "/" (checked with dpkg 1.21)
                if (p.ecosystem == "deb" and any(fnmatch.fnmatchcase(path, e) for e in exc)
                        and not any(fnmatch.fnmatchcase(path, i) for i in inc)):
                    r["excluded"] += 1       # dropped at install time by dpkg configuration
                else:
                    r["missing"].append(path)
                continue
            if got == digest.lower():
                r["verified"] += 1
            elif p.ecosystem == "apk" and path.startswith("/etc/"):
                r["config_changed"].append(path)   # apk keeps no conffile list: /etc is editable by design
            else:
                r["modified"].append(path)
        r["replaced_with"] = [x for path in r["modified"] for x in _replaced_with(res, path, p)]
        if not p.checksums or (r["verified"] + len(r["modified"]) + len(r["config_changed"]) == 0
                               and not r["missing"]):
            r["state"] = "not-checked"           # no checksums, or every listed file was skipped
        elif r["modified"]:
            r["state"] = "modified"
        elif r["missing"]:
            r["state"] = "incomplete"
        elif r["config_changed"]:
            r["state"] = "config-changed"
        else:
            r["state"] = "verified"
        p.integrity = r


# ------------------------------------------------------------------ CycloneDX

def purl(p: Pkg, osr: dict) -> str:
    q = lambda s: quote(s, safe="")          # noqa: E731
    distro = f"{osr.get('ID', '')}-{osr.get('VERSION_ID', '')}" if osr.get("ID") else ""
    if p.ecosystem == "deb":
        ns = osr.get("ID") or "debian"
        quals = [f"arch={q(p.arch)}"] if p.arch else []
        if distro:
            quals.append(f"distro={q(distro)}")
        if p.source != p.name or p.source_version:
            quals.append("upstream=" + q(p.source + (f"@{p.source_version}" if p.source_version else "")))
        return f"pkg:deb/{ns}/{q(p.name)}@{q(p.version)}" + ("?" + "&".join(quals) if quals else "")
    if p.ecosystem == "apk":
        quals = [f"arch={q(p.arch)}"] if p.arch else []
        if distro:
            quals.append(f"distro={q(distro)}")
        if p.source and p.source != p.name:
            quals.append(f"upstream={q(p.source)}")
        return f"pkg:apk/{osr.get('ID') or 'alpine'}/{q(p.name)}@{q(p.version)}" + ("?" + "&".join(quals) if quals else "")
    return f"pkg:pypi/{q(_norm(p.name))}@{q(p.version)}"


def component(p: Pkg, osr: dict) -> dict:
    u = purl(p, osr)
    props = [{"name": P_FOUND_BY, "value": f"{p.ecosystem}-catalog"}]
    if p.db_status:
        props.append({"name": P_DB_STATUS, "value": p.db_status})
    if p.integrity:
        i = p.integrity
        props.append({"name": P_INTEGRITY, "value": i["state"]})
        props.append({"name": P_INTEGRITY_DETAIL, "value":
                      f"verified={i['verified']} modified={len(i['modified'])} config_changed={len(i['config_changed'])} "
                      f"missing={len(i['missing'])} "
                      f"excluded={i['excluded']} conffiles_skipped={i['skipped_conffiles']} runtime={i['runtime']}"})
        props += [{"name": L.NS + "integrity:modified", "value": x} for x in i["modified"][:20]]
        props += [{"name": L.NS + "integrity:file_says",
                   "value": f"{x['path']}: {x['library']} {x['file_says']} (package {x['package_upstream']})"}
                  for x in i.get("replaced_with", [])[:20]]
    c = {"type": "library", "bom-ref": u, "name": p.name, "version": p.version, "purl": u,
         "evidence": {"occurrences": [{"location": p.db_path}]}, "properties": props}
    if p.licenses:
        c["licenses"] = [{"license": {"name": x}} for x in p.licenses]
    return c


def catalog(source: str, do_verify: bool = False) -> tuple[dict, dict]:
    """(CycloneDX document, summary)."""
    from binsbom.source import open_source
    with open_source(source, hardlinks=True) as res:
        osr = os_release(res)
        pkgs = dpkg(res) + apk(res) + python(res)
        if do_verify:
            verify(res, pkgs)
    comps = [component(p, osr) for p in pkgs]
    seen, uniq = set(), []
    for c in comps:                          # the same pypi dist in two site-packages: keep both, unique ref
        ref = c["bom-ref"]
        while ref in seen:
            ref += "#dup"
        c["bom-ref"] = ref
        seen.add(ref)
        uniq.append(c)
    summary = {"os": f"{osr.get('ID', '?')} {osr.get('VERSION_ID', '?')}",
               "packages": {e: sum(p.ecosystem == e for p in pkgs) for e in ("deb", "apk", "pypi")}}
    if do_verify:
        states: dict[str, int] = {}
        for p in pkgs:
            states[p.integrity["state"]] = states.get(p.integrity["state"], 0) + 1
        summary["integrity"] = dict(sorted(states.items()))
        summary["modified"] = [{"package": p.name, "version": p.version, "files": p.integrity["modified"][:20],
                                "file_says": p.integrity["replaced_with"][:20]}
                               for p in pkgs if p.integrity["modified"]]
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"tools": {"components": [{"type": "application", "name": "devsecops-catalog"}]},
                        "component": {"type": "container", "name": source.rsplit("/", 1)[-1]}},
           "components": uniq}
    return bom, summary


def main(argv=None) -> int:
    import argparse
    import json

    from .jsonio import write_json
    ap = argparse.ArgumentParser(prog="devsecops.catalog")
    ap.add_argument("source", help="dir:PATH | tar:PATH (a root file system)")
    ap.add_argument("-o", "--out", required=True, help="CycloneDX 1.6 JSON")
    ap.add_argument("--verify", action="store_true", help="compare files with the package database checksums")
    ap.add_argument("--summary", help="JSON: package counts, integrity states, modified files")
    a = ap.parse_args(argv)
    bom, s = catalog(a.source, a.verify)
    write_json(a.out, bom)
    if a.summary:
        write_json(a.summary, s)
    print(json.dumps({k: v for k, v in s.items() if k != "modified"}))
    for m in s.get("modified", [])[:20]:
        print(f"modified: {m['package']} {m['version']}: {', '.join(m['files'][:5])}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
