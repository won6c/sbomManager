"""Static libraries inside ELF files, as CycloneDX components.

Uses the part of binsbom that held up on Debian-built archives it had never
seen (library presence: 88/108 detected; no false report among 1283
stripped / 1188 scrubbed absence decisions over the DB's library names).
What did not hold up is left out on purpose:

- no version: outside the DB's own builds the candidate set never contained
  the true version (0/73). Candidates are kept only as a property, as a hint.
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

import json
from dataclasses import dataclass, field

from binsbom import db as dbmod
from binsbom.identify import identify_bytes
from binsbom.source import open_source

ORIGIN_PROP = "devsecops:origin"
ORIGIN = "binsbom-presence"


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


def scan(source: str, entries) -> dict:
    """source: dir:PATH | tar:PATH | file:PATH."""
    res = open_source(source)
    owned = package_owned(res)
    out = {"report": [], "covered_by_package": [], "suppressed": [], "elf_files_scanned": 0,
           "elf_files_package_owned": 0}
    for f in res.elf_files():
        path = f.location.path
        is_owned = path in owned
        out["elf_files_scanned"] += 1
        out["elf_files_package_owned"] += is_owned
        base = path.rsplit("/", 1)[-1]
        for i in identify_bytes(f.read(), entries):
            fd = Finding(i.library, path, f.sha256, i.method, list(i.versions),
                         sorted(i.matched)[:20], i.profile, is_owned)
            if is_owned and base.startswith(OWN_FILES.get(i.library, ())):
                out["covered_by_package"].append(fd)
            elif is_owned and i.method == "data":
                out["suppressed"].append(fd)
            else:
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
            {"name": ORIGIN_PROP, "value": ORIGIN},
            {"name": "devsecops:file_sha256", "value": f.sha256},
            {"name": "devsecops:match_method", "value": f.method},
            {"name": "devsecops:file_package_owned", "value": str(f.package_owned).lower()},
            *([{"name": "devsecops:matched_functions", "value": ",".join(f.matched)}] if f.matched else []),
            {"name": "devsecops:version_status", "value": "unknown"},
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
    a = ap.parse_args(argv)
    r = scan(a.source, load_db(a.db))
    json.dump({"source": a.source, "elf_files_scanned": r["elf_files_scanned"],
               "elf_files_package_owned": r["elf_files_package_owned"],
               "components": [component(f) for f in r["report"]],
               "covered_by_package": [_brief(f) for f in r["covered_by_package"]],
               "suppressed_data_only_in_package_file": [_brief(f) for f in r["suppressed"]]},
              open(a.out, "w"), indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
