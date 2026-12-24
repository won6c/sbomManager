"""Static libraries inside ELF files, as CycloneDX components.

Uses the part of binsbom that held up on Debian-built archives it had never
seen (library presence: 88/108 detected; no false report among 1283
stripped / 1188 scrubbed absence decisions over the DB's library names).
What did not hold up is left out on purpose:

- no version: outside the DB's own builds the candidate set never contained
  the true version (0/73). Candidates are kept only as a property, as a hint.
  A version *string* hint (version_strings.json: name or registered alias +
  release in one string) is added the same way: a property, never a version.
- no CVE verdicts: the function-level verdict was 0/336 outside our builds.

Every component carries `devsecops:origin = binsbom-presence`, so later steps
(merge, drift, gate) can keep it away from version matching.

Files owned by an OS package (dpkg *.list, apk installed DB) are still
scanned, because a package's file can carry a bundled copy of another library.
Two cases are not reported as components, only recorded:

- covered_by_package: the file *is* that library (libsqlite3.so -> sqlite);
  the package record already names it.
- suppressed: a data-table-only match inside a package-owned file. In the demo
  image both false reports were of this kind ("mbedtls" in libgnutls, "zlib"
  in gzip: those programs carry the same spec-defined tables). Fingerprint and
  string matches in package-owned files are reported.
"""
from __future__ import annotations

import gc
import hashlib
import json
import multiprocessing
import os
import re
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from binsbom import db as dbmod, matcher
from binsbom.identify import identify_bytes
from binsbom.source import open_source

from . import labels as L
from .jsonio import write_json
from .linked import Linker
from .labels import ORIGIN, ORIGIN_PROP  # noqa: F401  (re-exported)


@dataclass
class Finding:
    library: str
    path: str            # path inside the artifact
    sha256: str
    method: str          # data | fingerprint | string
    candidates: list[str]
    matched: list[str] = field(default_factory=list)   # function names (fingerprint matches)
    profile: str | None = None
    package_owned: bool = False
    hint: dict = field(default_factory=lambda: {"status": "no hint"})
    loads: str | None = None   # string matches only: the outside library of this project the file loads (linked.py)


VERSION_STRINGS = Path(__file__).with_name("version_strings.json")
_PATTERNS: dict | None = None
_RUN = re.compile(rb"[\x20-\x7e]{6,512}")


def _patterns() -> dict:
    global _PATTERNS
    if _PATTERNS is None:
        raw = json.loads(VERSION_STRINGS.read_text())
        _PATTERNS = {lib: [re.compile(p["regex"]) for p in pats] for lib, pats in raw.items() if not lib.startswith("_")}
    return _PATTERNS


def _alloc_ranges(data: bytes) -> list[tuple[int, int, str]]:
    """(start, end, name) of allocated, file-backed sections; PT_LOAD segments when there are no usable
    section headers (sstripped firmware)."""
    from io import BytesIO
    from elftools.elf.elffile import ELFFile
    try:
        elf = ELFFile(BytesIO(data))
        out = [(s["sh_offset"], s["sh_offset"] + s["sh_size"], s.name) for s in elf.iter_sections()
               if s["sh_flags"] & 0x2 and s["sh_type"] != "SHT_NOBITS" and s["sh_size"]
               and s["sh_offset"] + s["sh_size"] <= len(data)]
        if out:
            return out
        return [(g["p_offset"], g["p_offset"] + g["p_filesz"], "PT_LOAD") for g in elf.iter_segments()
                if g["p_type"] == "PT_LOAD" and g["p_filesz"]]
    except Exception:
        return []


def version_hint(data: bytes, library: str) -> dict:
    """Inventory-only hint: canonical name / registered alias + release in one printable run of an
    allocated section. One release -> hint; several -> conflicting hints (no version); none -> no hint."""
    pats = _patterns().get(library)
    if not pats:
        return {"status": "no hint"}
    found: dict[str, dict] = {}
    for start, end, sec in _alloc_ranges(data):
        for m in _RUN.finditer(data, start, end):
            run = m.group().decode("ascii")
            for p in pats:
                v = p.match(run)
                if v and v.group(1) not in found:
                    found[v.group(1)] = {"section": sec, "offset": m.start(), "excerpt": run.strip()[:80],
                                         "run_sha256": hashlib.sha256(m.group()).hexdigest()}
    if len(found) == 1:
        (ver, ev), = found.items()
        return {"status": "hint", "version": ver, "evidence": ev}
    if found:
        return {"status": "conflicting hints", "versions": sorted(found)}
    return {"status": "no hint"}


# file-name prefixes of each DB library's own shared object
OWN_FILES = {"zlib": ("libz.so",), "sqlite": ("libsqlite3.so",), "zstd": ("libzstd.so",),
             "pcre2": ("libpcre2-",), "lz4": ("liblz4.so",), "expat": ("libexpat.so", "libexpatw.so"),
             "mbedtls": ("libmbedtls.so", "libmbedcrypto.so", "libmbedx509.so"),
             "json-c": ("libjson-c.so",), "c-ares": ("libcares.so",), "nghttp2": ("libnghttp2.so",),
             "libyaml": ("libyaml-0.so", "libyaml.so"), "libmodbus": ("libmodbus.so",)}


def load_db(path: str):
    return dbmod.patterns(dbmod.load(path))


_MERGED_USR = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")


def _resolve(res, path: str) -> str:
    """dpkg lists /lib/... while merged-/usr images keep the file at /usr/lib/....
    Alias only when the listed path is absent and the /usr one is present."""
    p = "/" + path.lstrip("/").rstrip("/")
    if res.by_path(p) is None and p.startswith(_MERGED_USR) and res.by_path("/usr" + p) is not None:
        return "/usr" + p
    return p


def package_owned(res) -> set[str]:
    owned: set[str] = set()
    for f in res:
        path = f.location.path
        if path.startswith("/var/lib/dpkg/info/") and path.endswith(".list"):
            for line in f.read().decode(errors="replace").splitlines():
                if line.strip():
                    owned.add(_resolve(res, line.strip()))
        elif path in ("/lib/apk/db/installed", "/usr/lib/apk/db/installed"):
            d = ""
            for line in f.read().decode(errors="replace").splitlines():
                if line.startswith("F:"):
                    d = line[2:]
                elif line.startswith("R:"):
                    owned.add(_resolve(res, f"{d}/{line[2:]}"))
    return owned


MAX_JOBS = 4                 # each worker holds one file and its hits; the DB is shared
_ENTRIES = None              # set before the workers are forked


def _identify(entries, path: str, sha256: str, is_owned: bool, data: bytes) -> list[Finding]:
    return [Finding(i.library, path, sha256, i.method, list(i.versions), sorted(i.matched)[:20], i.profile, is_owned,
                    version_hint(data, i.library)) for i in identify_bytes(data, entries)]


def _in_worker(*file) -> list[Finding]:
    return _identify(_ENTRIES, *file)


def _identify_all(files, entries, jobs: int):
    """Findings per file, in file order. An error in a worker, or a worker that dies, ends the scan: no file is dropped."""
    if jobs <= 1 or "fork" not in multiprocessing.get_all_start_methods():
        for file in files:
            yield _identify(entries, *file)
        return
    global _ENTRIES
    _ENTRIES = entries
    matcher._indexes(entries)                       # built once, then shared with the workers by fork
    gc.freeze()                                     # collections in a worker would copy the shared pages
    try:
        with ProcessPoolExecutor(jobs, mp_context=multiprocessing.get_context("fork")) as pool:
            waiting: deque = deque()                # bounded, so that few files are in memory at once
            for file in files:
                waiting.append(pool.submit(_in_worker, *file))
                if len(waiting) >= 2 * jobs:
                    yield waiting.popleft().result()
            while waiting:
                yield waiting.popleft().result()
    finally:
        gc.unfreeze()
        _ENTRIES = None


def scan(source: str, entries, jobs: int = 1) -> dict:
    """source: dir:PATH | tar:PATH | file:PATH. The result does not depend on jobs."""
    with open_source(source) as res:
        owned = package_owned(res)
        linker = Linker(res)
        out = {"report": [], "covered_by_package": [], "suppressed": [], "elf_files_scanned": 0,
               "elf_files_package_owned": 0}

        def files():
            for f in res.elf_files():
                is_owned = f.location.path in owned
                out["elf_files_scanned"] += 1
                out["elf_files_package_owned"] += is_owned
                yield f.location.path, f.sha256, is_owned, f.read()

        for found in _identify_all(files(), entries, jobs):
            for fd in found:
                base = fd.path.rsplit("/", 1)[-1]
                if fd.package_owned and base.startswith(OWN_FILES.get(fd.library, ())):
                    out["covered_by_package"].append(fd)
                elif fd.package_owned and fd.method == "data":
                    out["suppressed"].append(fd)
                else:
                    if fd.method == "string":
                        fd.loads = linker.provider(fd.path, fd.library, OWN_FILES.get(fd.library, ()))
                    out["report"].append(fd)
    return out


def component(f: Finding) -> dict:
    return {
        "type": "library",
        "bom-ref": f"binsbom:{f.library}#{f.path}",
        "name": f.library,
        # generic purl, deliberately without a version: nothing may match it by version
        "purl": f"pkg:generic/{f.library}",
        "evidence": {
            "identity": [{"field": "name", "methods": [{"technique": "binary-analysis",
                                                         "confidence": 0.5,
                                                         "value": f"binsbom {f.method} match"}]}],
            "occurrences": [{"location": f.path}],
        },
        "properties": [
            {"name": L.P_ORIGIN, "value": L.ORIGIN_PRESENCE},
            {"name": "devsecops:file_sha256", "value": f.sha256},
            {"name": "devsecops:match_method", "value": f.method},
            {"name": "devsecops:file_package_owned", "value": str(f.package_owned).lower()},
            *([{"name": "devsecops:matched_functions", "value": ",".join(f.matched)}] if f.matched else []),
            {"name": "devsecops:version_status", "value": "unknown"},
            # inventory only: upstream release read from a version string; not used for matching or the gate
            {"name": "devsecops:version_hint_status", "value": f.hint["status"]},
            *([{"name": "devsecops:version_hint", "value": f.hint["version"]},
               {"name": "devsecops:version_hint_evidence", "value": json.dumps(f.hint["evidence"], sort_keys=True)}]
              if f.hint["status"] == "hint" else []),
            *([{"name": "devsecops:version_hint_conflicts", "value": ",".join(f.hint["versions"])}]
              if f.hint["status"] == "conflicting hints" else []),
            *([{"name": L.P_LOADS, "value": f.loads}] if f.loads else []),
            # a hint for a human, never used for matching
            {"name": "devsecops:candidate_versions_unverified", "value": ",".join(f.candidates)},
        ],
    }


def _brief(f: Finding) -> dict:
    return {"library": f.library, "path": f.path, "method": f.method}


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="devsecops.presence")
    ap.add_argument("source")
    ap.add_argument("--db", required=True)
    ap.add_argument("-o", "--out", required=True, help="JSON: components + what was recorded but not reported")
    ap.add_argument("--jobs", type=int, default=min(MAX_JOBS, os.cpu_count() or 1), help="worker processes (default: %(default)s)")
    a = ap.parse_args(argv)
    r = scan(a.source, load_db(a.db), a.jobs)
    write_json(a.out, {"source": a.source, "elf_files_scanned": r["elf_files_scanned"],
               "elf_files_package_owned": r["elf_files_package_owned"],
               "components": [component(f) for f in r["report"]],
               "covered_by_package": [_brief(f) for f in r["covered_by_package"]],
               "suppressed_data_only_in_package_file": [_brief(f) for f in r["suppressed"]]})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
