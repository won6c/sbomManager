"""Build records: which static archives the linker put into an output we built.

Input: bundles written by scripts/buildinfo_wrap.sh (GNU ld -Map map, argv, linker
version, /etc/os-release, output sha256, and per archive: hashes, `dpkg -S`,
`dpkg-query`, md5sums line). Output: CycloneDX components for Debian-owned
archives whose members stayed in the map, attached to the scanned file with the
same sha256.

Every record is **self-reported and review-only**. The bundle is written inside a
build the PR controls, so it can be skipped or edited. Accordingly:

- components carry `devsecops:version_provenance = build-record-unverified`; the
  gate warns on their matches and never blocks or passes because of them;
- they only add findings: nothing else is removed or weakened;
- md5sums and os-release are recorded as observations, never used as evidence of
  integrity or of the archive's distro.

Scope (anything else is `not-assessed`): GNU ld 2.40 maps, build stage observed as
Debian 12. `retained_map_extent` is the summed size of the member's input sections
listed in the map's memory map (sections in "Discarded input sections" are not listed
there). The map has no section flags, so non-allocated sections such as .comment count
too: this is a map observation, not proof that the member's code is in the final file.
A map is accepted only when it ends with the OUTPUT(...) line of the recorded output;
thin archives and archives with duplicate member names are parse-ambiguous.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .mdsafe import md

ORIGIN_PROP = "devsecops:origin"
ORIGIN = "build-record"
PROVENANCE = "build-record-unverified"
SUPPORTED_LD = re.compile(r"^GNU ld .* 2\.40(\D|$)")
SUPPORTED_OS = {("debian", "12")}

HDR_MEMBERS = "Archive member included to satisfy reference by file (symbol)"
HDR_MEMMAP = "Linker script and memory map"
TOP_HEADERS = {HDR_MEMBERS, "Merging program properties", "As-needed library included to satisfy reference by file (symbol)",
               "Discarded input sections", "Memory Configuration", "Allocating common symbols", HDR_MEMMAP}
MEMBER = re.compile(r"^(\S+?\.a)\(([^()]+)\)")
SECTION_ONE = re.compile(r"^ ([^\s*]\S*)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+(\S.*?)\s*$")
SECTION_NAME = re.compile(r"^ ([^\s*]\S*)\s*$")
SECTION_REST = re.compile(r"^\s{2,}0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+(\S.*?)\s*$")
OUTPUT_LINE = re.compile(r"^OUTPUT\((\S+) [^)]*\)\s*$")


@dataclass
class MapInfo:
    ok: bool
    members: dict = field(default_factory=dict)     # archive path (as in map) -> [member, ...]
    extent: dict = field(default_factory=dict)      # (archive, member) -> bytes
    lto_sections: bool = False
    duplicate_members: set = field(default_factory=set)
    output: str | None = None                       # path in the OUTPUT(...) line, only if it is the last line
    unparsed_members: list = field(default_factory=list)  # member-section lines that are not "X.a(member)"


def parse_map(text: str) -> MapInfo:
    lines = text.splitlines()
    if HDR_MEMMAP not in lines:
        return MapInfo(ok=False)
    info = MapInfo(ok=True)
    section = None
    pending = None
    for line in lines:
        if line in TOP_HEADERS:
            section, pending = line, None
            continue
        if section == HDR_MEMBERS:
            m = MEMBER.match(line)
            if not m and line.strip() and not line[0].isspace():
                info.unparsed_members.append(line[:200])   # e.g. an archive path with a space
            if m:
                lst = info.members.setdefault(m.group(1), [])
                if m.group(2) in lst:
                    info.duplicate_members.add(m.group(1))
                lst.append(m.group(2))
        elif section == HDR_MEMMAP:
            name = size = None
            owner = ""
            m = SECTION_ONE.match(line)
            if m:
                name, size, owner = m.group(1), int(m.group(3), 16), m.group(4)
                pending = None
            elif pending and (r := SECTION_REST.match(line)):
                name, size, owner = pending, int(r.group(2), 16), r.group(3)
                pending = None
            else:
                n = SECTION_NAME.match(line)
                pending = n.group(1) if n else None
            if name is None:
                continue
            if name.startswith(".gnu.lto_"):
                info.lto_sections = True
            mm = MEMBER.match(owner)
            if mm:
                key = (mm.group(1), mm.group(2))
                info.extent[key] = info.extent.get(key, 0) + size
    last = next((ln for ln in reversed(lines) if ln.strip()), "")
    o = OUTPUT_LINE.match(last)
    info.output = o.group(1) if o else None       # anything after OUTPUT(...) means a damaged map
    return info


def _os_release(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        k, _, v = line.partition("=")
        if k in ("ID", "VERSION_ID"):
            out[k] = v.strip().strip('"')
    return out


def _facts(text: str) -> dict:
    """map path -> archive facts; realpath -> dpkg facts."""
    archives, dpkg, unresolved = {}, {}, []
    for line in text.splitlines():
        f = line.split("\t")
        if f[0] in ("unresolved", "skipped") and len(f) == 2:
            unresolved.append(f[1])
        elif f[0] == "archive" and len(f) == 6:
            archives[f[1]] = {"realpath": f[2], "sha256": f[3], "md5": f[4], "format": f[5]}
        elif f[0] == "members" and len(f) == 4:
            dpkg.setdefault(f[1], {})["members"] = {"count": f[2], "duplicate": f[3] or None}
        elif f[0] == "dpkgS" and len(f) == 3:
            dpkg.setdefault(f[1], {}).setdefault("dpkgS", []).append(f[2])
        elif f[0] == "query" and len(f) == 6:
            dpkg.setdefault(f[1], {})["query"] = f[2:]
        elif f[0] == "md5sums" and len(f) == 3:
            dpkg.setdefault(f[1], {})["md5sums"] = f[2]
    return {"archives": archives, "dpkg": dpkg, "unresolved": unresolved}


def owner(realpath: str, md5: str, dpkg: dict) -> dict:
    d = dpkg.get(realpath, {})
    owners = []
    for line in d.get("dpkgS", []):
        if line.startswith("diversion by "):
            continue
        pkgs, sep, path = line.partition(": ")
        if sep and path == realpath:
            owners += [p.strip() for p in pkgs.split(",")]
    if not owners:
        return {"status": "unknown", "reason": "no dpkg owner"}
    if len(owners) > 1:
        return {"status": "unknown", "reason": f"several dpkg owners: {', '.join(owners)}"}
    q = d.get("query")
    if not q or q[0] != owners[0] or not all(q):
        return {"status": "mismatch", "reason": "dpkg-query result missing or for another package"}
    pkg, _, arch = q[0].partition(":")
    md5sums = d.get("md5sums")
    return {"status": "dpkg", "binary_package": pkg, "arch": arch or None, "binary_version": q[1],
            "source_package": q[2], "source_version": q[3],
            "payload_consistency": "n/a" if not md5sums else ("same" if md5sums == md5 else "different")}


def purl(source: str, version: str, version_id: str) -> str:
    from packageurl import PackageURL      # here, not at module load: the trusted renderer needs no dependencies
    return PackageURL(type="deb", namespace="debian", name=source, version=version,
                      qualifiers={"arch": "source", "distro": f"debian-{version_id}"}).to_string()


def _read(d: Path, name: str) -> str:
    p = d / name
    return p.read_text(errors="replace") if p.is_file() else ""


def load_record(d: Path) -> dict:
    """One bundle directory -> one full record (every observation kept, inputs with their status)."""
    argv = [a for a in _read(d, "argv0").split("\0") if a]
    ld_lines = _read(d, "ld").splitlines()
    linker_path, ld_version = (ld_lines + ["", ""])[:2]
    out_f = _read(d, "output").rstrip("\n").split("\t")
    map_text = _read(d, "link.map")
    rec = {"invocation_id": d.name, "argv": argv, "linker_path": linker_path, "linker_version": ld_version.strip(),
           "os_release_observed": _os_release(_read(d, "os-release")),
           "dpkg_db_root": _read(d, "dpkg_db_root").strip() or None,
           "output_path": out_f[1] if len(out_f) == 2 else None,
           "output_sha256_at_link": out_f[0] if len(out_f) == 2 and re.fullmatch(r"[0-9a-f]{64}", out_f[0]) else None,
           "map_path": str(d / "link.map"), "build_cwd": _read(d, "cwd").strip() or None,
           "map_present": bool(map_text),
           "map_sha256": hashlib.sha256(map_text.encode()).hexdigest() if map_text else None,
           "inputs": [], "status": "ok", "parse_status": None, "lto": None}
    if not rec["map_present"] or not rec["output_sha256_at_link"] or not rec["output_path"]:
        rec["status"] = "incomplete"; rec["reason"] = "bundle lacks the map or the output hash"
        return rec
    o = rec["os_release_observed"]
    if not SUPPORTED_LD.match(rec["linker_version"]):
        rec["status"] = "not-assessed"; rec["reason"] = f"linker not in scope: {rec['linker_version'] or '?'}"
        return rec
    if (o.get("ID"), o.get("VERSION_ID")) not in SUPPORTED_OS:
        rec["status"] = "not-assessed"; rec["reason"] = f"build stage observed as {o.get('ID')} {o.get('VERSION_ID')}"
        return rec
    info = parse_map(map_text)
    if not info.ok or info.output != rec["output_path"] or info.unparsed_members:
        rec["status"] = rec["parse_status"] = "parse-ambiguous"
        rec["reason"] = ("no memory map in link.map" if not info.ok
                         else f"archive member lines not parseable: {info.unparsed_members[:3]}" if info.unparsed_members
                         else "map truncated, damaged or not for this output (last line is not its OUTPUT(...))")
        return rec
    rec["parse_status"] = "ok"
    lto = info.lto_sections or any(a.startswith("-flto") for a in argv)
    rec["lto"] = lto
    facts = _facts(_read(d, "facts.tsv"))
    for archive, members in sorted(info.members.items()):
        a = facts["archives"].get(archive)
        listing = facts["dpkg"].get(a["realpath"], {}).get("members") if a else None
        ext = {m: info.extent.get((archive, m), 0) for m in members}
        inp = {"archive_path": archive, "realpath": a["realpath"] if a else None,
               "archive_sha256": a["sha256"] if a else None, "archive_md5": a["md5"] if a else None,
               "archive_format": a["format"] if a else None, "archive_listing": listing,
               "members": [{"member": m, "retained_map_extent": n} for m, n in ext.items()],
               "retained_map_extent": sum(ext.values())}
        if (not a or a["format"] != "regular" or listing is None or listing["duplicate"]
                or archive in info.duplicate_members):
            inp["status"] = "parse-ambiguous"
            inp["reason"] = ("archive not hashed" if not a else f"{a['format']} archive" if a["format"] != "regular"
                             else "no member listing" if listing is None else "duplicate member names")
        elif lto:
            inp["status"] = "lto-unresolved"
        elif inp["retained_map_extent"] > 0:
            inp["status"] = "retained_in_map"
        else:
            inp["status"] = "extracted-but-discarded"
        inp["owner"] = owner(a["realpath"], a["md5"], facts["dpkg"]) if a else {"status": "unknown", "reason": "archive not hashed"}
        rec["inputs"].append(inp)
    # thin archives: the map names their members as plain object paths, so what came from them cannot be
    # told apart; report each one as ambiguous instead of silently dropping it
    for path, a in sorted(facts["archives"].items()):
        if a["format"] != "regular" and path not in info.members:
            rec["inputs"].append({"archive_path": path, "realpath": a["realpath"], "archive_sha256": a["sha256"],
                                  "archive_md5": a["md5"], "archive_format": a["format"], "archive_listing": None,
                                  "members": [], "retained_map_extent": 0, "status": "parse-ambiguous",
                                  "reason": f"{a['format']} archive: members are not attributable from the map",
                                  "owner": owner(a["realpath"], a["md5"], facts["dpkg"])})
    for path in facts["unresolved"]:
        if not any(i["archive_path"] == path for i in rec["inputs"]):
            rec["inputs"].append({"archive_path": path, "realpath": None, "members": [], "retained_map_extent": 0,
                                  "status": "parse-ambiguous", "reason": "archive named in the map not readable",
                                  "owner": {"status": "unknown", "reason": "archive not hashed"}})
    # one ambiguous input makes the whole record ambiguous: no component from it at all
    amb = [i["archive_path"] for i in rec["inputs"] if i["status"] == "parse-ambiguous"]
    if amb:
        rec["status"] = rec["parse_status"] = "parse-ambiguous"
        rec["reason"] = f"ambiguous archive input(s): {amb[:3]}"
    return rec


def load_records(root: str) -> list[dict]:
    rootp = Path(root)
    dirs = sorted({p.parent for p in rootp.rglob("output")})
    return [load_record(d) for d in dirs]


def components_for(rec: dict, location: str) -> list[dict]:
    if rec["status"] != "ok":
        return []
    vid = rec["os_release_observed"]["VERSION_ID"]
    out = []
    for inp in rec["inputs"]:
        ow = inp["owner"]
        if inp["status"] != "retained_in_map" or ow["status"] != "dpkg":
            continue   # unknown owner: never guess a name; other statuses are reported, not componentised
        p = purl(ow["source_package"], ow["source_version"], vid)
        retained = [m["member"] for m in inp["members"] if m["retained_map_extent"] > 0]
        props = {
            ORIGIN_PROP: ORIGIN,
            "devsecops:version_provenance": PROVENANCE,
            "devsecops:self_reported": "true",
            "devsecops:build:invocation": rec["invocation_id"],
            "devsecops:build:binary_package": f"{ow['binary_package']}:{ow['arch']}" if ow["arch"] else ow["binary_package"],
            "devsecops:build:binary_version": ow["binary_version"],
            "devsecops:build:source": f"{ow['source_package']} {ow['source_version']}",
            "devsecops:build:archive": inp["realpath"] or inp["archive_path"],
            "devsecops:build:archive_sha256": inp["archive_sha256"] or "",
            "devsecops:build:retained_members": ",".join(retained[:50]),
            "devsecops:build:retained_map_extent": str(inp["retained_map_extent"]),
            "devsecops:build:payload_consistency": ow["payload_consistency"],
            "devsecops:build:os_release_observed": f"{rec['os_release_observed'].get('ID')} {vid}",
        }
        out.append({
            "type": "library",
            "bom-ref": f"build-record:{ow['source_package']}#{location}#{rec['invocation_id']}",
            "name": ow["source_package"],
            "version": ow["source_version"],
            "purl": p,
            "evidence": {"occurrences": [{"location": location}]},
            "properties": [{"name": k, "value": v} for k, v in props.items()],
        })
    return out


def _merge_same_ref(comps: list[dict]) -> list[dict]:
    """Several archives of one source package in one output (libgcc.a + libgcc_eh.a -> gcc-12) give the
    same bom-ref; CycloneDX needs it unique. Keep one component and list every archive."""
    out: dict[str, dict] = {}
    multi = ("devsecops:build:archive", "devsecops:build:archive_sha256", "devsecops:build:retained_members",
             "devsecops:build:retained_map_extent", "devsecops:build:payload_consistency")
    for c in comps:
        ref = c["bom-ref"]
        if ref not in out:
            out[ref] = c
            continue
        have = {p["name"]: p for p in out[ref]["properties"]}
        for p in c["properties"]:
            if p["name"] in multi:
                have[p["name"]]["value"] += ";" + p["value"]
    return list(out.values())


def attach(records: list[dict], files: dict[str, str], expect: list[str] | None = None) -> dict:
    """files: path inside the artifact -> sha256. A record attaches to every file whose sha256
    equals the output's sha256 right after linking; any later change (strip, objcopy, signing)
    leaves it unlinked."""
    by_sha: dict[str, list[str]] = {}
    for path, sha in files.items():
        by_sha.setdefault(sha, []).append(path)
    comps, full = [], []
    attached_paths = set()
    for rec in records:
        locs = sorted(by_sha.get(rec.get("output_sha256_at_link") or "", []))
        state = rec["status"] if rec["status"] != "ok" else ("attached" if locs else "unlinked_build_record")
        for loc in locs if rec["status"] == "ok" else []:
            comps += components_for(rec, loc)
            attached_paths.add(loc)
        full.append({**rec, "attach_state": state, "attached_to": locs})
    comps = _merge_same_ref(comps)
    missing = sorted(p for p in (expect or []) if p not in attached_paths)
    return {"components": comps, "records": full, "build_record_missing": missing,
            "note": "self-reported build records; review-only: their matches warn and never change the gate"}


def scan_files(source: str) -> dict[str, str]:
    from binsbom.source import open_source
    return {f.location.path: f.sha256 for f in open_source(source).elf_files()}


RENDER_MAX_BYTES = 20 * 1024 * 1024     # a PR-produced JSON larger than this is not rendered


def _num(v) -> str:
    try:
        return str(int(v))
    except (TypeError, ValueError):
        return "?"


def markdown(res: dict, max_rows: int = 60) -> str:
    """Rendered from the JSON by trusted code (the report job runs this on the default branch's checkout):
    every cell escaped and bounded, row count capped. Tolerates malformed input."""
    lines = ["### Build records (self-reported, review-only)", "",
             "| output | state | archive | owner | source package | map extent | status |", "|---|---|---|---|---|---|---|"]
    def rows():
        miss = res.get("build_record_missing") if isinstance(res, dict) else None
        for p in miss if isinstance(miss, list) else []:          # first: these are what a reviewer must see
            yield f"| {md(p)} | build record missing | | | | | expected output with no attached record |"
        recs = res.get("records") if isinstance(res, dict) else None
        for r in recs if isinstance(recs, list) else []:
            if not isinstance(r, dict):
                continue
            at = r.get("attached_to") if isinstance(r.get("attached_to"), list) else []
            where = md(", ".join(map(str, at[:3])) or r.get("output_path") or "?")
            state = md(r.get("attach_state") or r.get("status"))
            inputs = r.get("inputs") if isinstance(r.get("inputs"), list) else []
            if not inputs:
                yield f"| {where} | {state} | | | | | {md(r.get('reason') or '')} |"
            for i in inputs:
                if not isinstance(i, dict):
                    continue
                ow = i.get("owner") if isinstance(i.get("owner"), dict) else {}
                src = f"{ow.get('source_package')} {ow.get('source_version')}" if ow.get("status") == "dpkg" else ""
                yield (f"| {where} | {state} | {md(os.path.basename(str(i.get('realpath') or i.get('archive_path') or '')))} | "
                       f"{md(ow.get('status'))} | {md(src)} | {_num(i.get('retained_map_extent'))} | {md(i.get('status'))} |")

    shown = list(itertools.islice(rows(), max_rows + 1))    # stops iterating after the cap
    lines += shown[:max_rows]
    if len(shown) > max_rows:
        lines.append("| … more rows in buildinfo.json | | | | | | |")
    lines += ["", "_Recorded inside the build, so it can be skipped or edited: Grype matches on these components are "
              "warnings and never change the gate. `map extent` comes from the linker map, which has no section flags; "
              "it is not proof that the code is in the final file._"]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    import argparse
    import sys
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["render"]:
        # trusted re-rendering of a (possibly PR-produced) buildinfo.json
        ap = argparse.ArgumentParser(prog="devsecops.buildinfo render")
        ap.add_argument("json"); ap.add_argument("--markdown", required=True)
        a = ap.parse_args(argv[1:])
        bad = "_buildinfo.json missing, too large or malformed; not rendered_\n"
        try:
            if os.path.getsize(a.json) > RENDER_MAX_BYTES:
                raise ValueError("too large")
            res = json.load(open(a.json))
            if not isinstance(res, dict):
                raise ValueError("not an object")
            text = markdown(res)
        except Exception:                 # say so, render nothing from it
            text = bad
        open(a.markdown, "w").write(text)
        return 0
    ap = argparse.ArgumentParser(prog="devsecops.buildinfo")
    ap.add_argument("bundles", help="directory with buildinfo_wrap.sh bundles (may be empty)")
    ap.add_argument("source", help="artifact: dir:PATH | tar:PATH | file:PATH")
    ap.add_argument("--expect", action="append", default=[], help="path inside the artifact that must have a record")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--markdown")
    a = ap.parse_args(argv)
    res = attach(load_records(a.bundles) if Path(a.bundles).is_dir() else [], scan_files(a.source), a.expect)
    json.dump(res, open(a.out, "w"), indent=2)
    if a.markdown:
        open(a.markdown, "w").write(markdown(res))
    print(json.dumps({"components": len(res["components"]), "records": len(res["records"]),
                      "missing": len(res["build_record_missing"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
