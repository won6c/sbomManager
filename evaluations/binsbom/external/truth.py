"""Ground truth for the external-binary pilot, built before any scan.

usage: python truth.py <external_out>   -> <external_out>/truth.jsonl + label table on stdout

Per binary:
  libraries  every one of the 12 DB libraries with at least one retained input section from its
             archive(s) in the linker map (attribution by archive path, not by symbol name)
  functions  for each fix-touched function of each CVE of the target library: present (symbol whose
             address lies in a retained section of the library's archive; .isra/.constprop/.part/.cold
             clones count), absent, or unknown (the archive member defining it is retained but no symbol:
             possibly inlined)
  labels     one CVE label per (binary, CVE), first matching rule wins:
             Not Present > Not Affected (tracker) > Unknown (range vs tracker) > Not Affected (range)
             > Fixed (adjudication.json) > Affected > Unknown
             Affected: Debian 11 release-day build whose exact source version is older than every DSA/DLA fixed
             version for the CVE; Debian 13: Security Tracker status "open" for trixie (approved plan rule; no
             Debian 13 row reaches it in this freeze)
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "src"))
from binsbom.versions import in_ranges  # noqa: E402

ARCHIVES = {"libz.a": "zlib", "libmbedtls.a": "mbedtls", "libmbedx509.a": "mbedtls", "libmbedcrypto.a": "mbedtls",
            "libsqlite3.a": "sqlite", "libexpat.a": "expat", "liblz4.a": "lz4", "libzstd.a": "zstd",
            "libpcre2-8.a": "pcre2", "libyaml.a": "libyaml", "libjson-c.a": "json-c", "libcares.a": "c-ares",
            "libnghttp2.a": "nghttp2", "libmodbus.a": "libmodbus"}
SRC = {"zlib": "zlib", "mbedtls": "mbedtls", "sqlite": "sqlite3", "expat": "expat", "lz4": "lz4", "zstd": "libzstd",
       "pcre2": "pcre2", "libyaml": "libyaml", "json-c": "json-c", "c-ares": "c-ares", "nghttp2": "nghttp2"}
BUILDS = {"bullseye": "bullseye", "bullseye-release": "bullseye", "trixie": "trixie"}
CLONE = re.compile(r"\.(isra|constprop|part|cold|lto_priv)\.?\d*")
SECTION = re.compile(r"^\s*(\S+)?\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+\.a)\(([^)]+)\)\s*$")


def retained_sections(map_path):
    """(start, end, archive basename, member, archive path) for every retained input section with size > 0."""
    out, live = [], False
    for line in open(map_path, errors="replace"):
        if line.startswith("Linker script and memory map"):
            live = True
            continue
        if not live:
            continue
        m = SECTION.match(line)
        if m:
            start, size = int(m.group(2), 16), int(m.group(3), 16)
            if size and start:
                out.append((start, start + size, Path(m.group(4)).name, m.group(5), m.group(4)))
    return out


def symbols(plain):
    res = subprocess.run(["nm", "--defined-only", plain], capture_output=True, text=True).stdout
    out = []
    for line in res.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] in "Tt":
            out.append((int(p[0], 16), p[2]))
    return out


def archive_members(defs_file):
    """function name -> set of (archive, member) that define it."""
    out = {}
    for line in open(defs_file):
        m = re.match(r"([^:]+):([^:]+):[0-9a-f]+ [TtWi] (\S+)", line)
        if m:
            out.setdefault(CLONE.sub("", m.group(3)), set()).add((m.group(1), m.group(2)))
    return out


def function_state(f, lib_archives, secs, syms, defs):
    base = CLONE.sub("", f)
    for addr, name in syms:
        if CLONE.sub("", name) == base and any(s <= addr < e and a in lib_archives for s, e, a, _, _ in secs):
            return "present"
    members = defs.get(base, set())
    if any((a, mem) in members for _, _, a, mem, _ in secs if a in lib_archives):
        return "unknown"
    return "absent"


def formula(c, state):
    def all_(fs):
        st = [state[f] for f in fs]
        return "absent" if "absent" in st else "unknown" if "unknown" in st else "present"

    def any_(fs):
        st = [state[f] for f in fs]
        return "present" if "present" in st else "absent" if all(s == "absent" for s in st) else "unknown"
    parts = []
    if c.get("requires_all"):
        parts.append(all_(c["requires_all"]))
    if c.get("requires_any"):
        parts.append(any_(c["requires_any"]))
    return all_dummy(parts)


def all_dummy(parts):
    return "absent" if "absent" in parts else "unknown" if "unknown" in parts else "present"


def dpkg_lt(a, b):
    return subprocess.run(["dpkg", "--compare-versions", a, "lt", b]).returncode == 0


def main():
    O = Path(sys.argv[1])
    repo = HERE.parents[2]
    cves = {}
    for f in (repo / "src/binsbom/data").glob("*_cves.json"):
        d = json.loads(f.read_text())
        cves[d["library"]] = d
    versions = json.loads((HERE / "versions.json").read_text())
    adj = json.loads((HERE / "adjudication.json").read_text())
    tracker = json.loads((O / "debian_tracker.json").read_text())
    d11 = json.loads((O / "osv/debian11_records.json").read_text())
    rows, table = [], Counter()
    for build, rel in BUILDS.items():
        bdir = O / build
        defs = archive_members(bdir / "archive_defs.txt") if (bdir / "archive_defs.txt").exists() else \
            archive_members(O / rel / "archive_defs.txt")
        if build != "bullseye-release":  # final builds: the table must match what was installed
            srcver = {l.split("\t")[2]: l.split("\t")[3].strip() for l in open(bdir / "dpkg.tsv")}
            for lib, (dv, _) in versions[build].items():
                assert srcver[SRC[lib]] == dv, (build, lib, srcver[SRC[lib]], dv)
        for b in map(json.loads, open(bdir / "built.jsonl")):
            if b["status"] != "ok":
                continue
            lib, caller = b["library"], b["caller"]
            plain = bdir / "bin" / lib / f"{caller}.plain"
            secs = retained_sections(plain.with_suffix(".map"))
            present_libs = sorted({ARCHIVES[a] for _, _, a, _, _ in secs if a in ARCHIVES})
            # attribution by path: release-day builds must take every DB-library archive from the extracted
            # release-day package (/tmp/rt/<lib>/), final builds from the system path only
            for _, _, a, _, full in secs:
                if a in ARCHIVES:
                    want = f"/tmp/rt/{ARCHIVES[a]}/" if build == "bullseye-release" else None
                    ok = (want in full) if want else ("/tmp/rt/" not in full)
                    assert ok, (build, lib, caller, full)
            row = {"build": build, "library": lib, "caller": caller, "path": str(plain.relative_to(O)),
                   "libraries": present_libs}
            if lib in SRC:
                debver, upver = versions[build][lib]
                row.update(debian_version=debver, version=upver)
                lib_arch = {a for a, l in ARCHIVES.items() if l == lib}
                syms = symbols(plain)
                funcs = {f for c in cves[lib]["cves"] for f in c.get("requires_all", []) + c.get("requires_any", [])}
                state = {f: function_state(f, lib_arch, secs, syms, defs) for f in sorted(funcs)}
                labels = {}
                for c in cves[lib]["cves"]:
                    cid = c["id"]
                    if c.get("outside_library"):
                        continue
                    inr = in_ranges(upver, c["ranges"])
                    fs = formula(c, state)
                    t = tracker.get(SRC[lib], {}).get(cid, {}).get("releases", {}).get("trixie") if rel == "trixie" else None
                    fixed11 = [x for r in d11.get(SRC[lib], []) if cid in r["aliases"] for x in r["fixed"]]
                    if fs == "absent":
                        lab = "Not Present"
                    elif fs == "unknown":
                        lab = "Unknown (inlined?)"
                    elif t and t["status"] == "resolved" and t.get("fixed_version") == "0":
                        lab = "Not Affected (tracker)"
                    elif not inr and t and t["status"] == "open":
                        lab = "Unknown (range vs tracker)"
                    elif not inr:
                        lab = "Not Affected (range)"
                    elif cid in adj.get(rel, {}) and build != "bullseye-release":
                        v = adj[rel][cid]["verdict"]
                        lab = "Fixed" if v == "Fixed" else "Unknown (fix not verifiable)"
                    elif rel == "trixie" and t and t["status"] == "open":
                        lab = "Affected"
                    elif build == "bullseye-release" and fixed11 and all(dpkg_lt(debver, x) for x in fixed11):
                        lab = "Affected"
                    else:
                        lab = "Unknown (no Debian record)"
                    labels[cid] = lab
                    table[(build, lab)] += 1
                row.update(functions=state, labels=labels)
            rows.append(row)
    with open(O / "truth.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(f"{len(rows)} binaries")
    for (b, l), n in sorted(table.items()):
        print(f"{b:18} {l:28} {n}")


if __name__ == "__main__":
    main()
