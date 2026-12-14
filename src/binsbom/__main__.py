"""python -m binsbom build-db <lib_root> <library> -o db.json
python -m binsbom scan <elf> --db db.json [-o sbom.json]"""
from __future__ import annotations

import argparse
import json
import sys

from . import db as dbmod
from .identify import identify, load_cves, verdicts


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="binsbom")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build-db")
    b.add_argument("lib_root"); b.add_argument("library"); b.add_argument("-o", required=True)
    b.add_argument("--profiles", nargs="*")
    s = sub.add_parser("scan")
    s.add_argument("elf"); s.add_argument("--db", required=True); s.add_argument("-o")
    a = ap.parse_args(argv)

    if a.cmd == "build-db":
        d = dbmod.build(a.lib_root, a.library, a.profiles)
        json.dump(d, open(a.o, "w"))
        print(f"{len(d['patterns'])} patterns -> {a.o}", file=sys.stderr)
        return 0

    from .sbom import document
    entries = dbmod.patterns(dbmod.load(a.db))
    results, prefixes = [], {}
    for ident in identify(a.elf, entries):
        cves = load_cves(ident.library)
        prefixes[ident.library] = cves["cpe_prefix"]
        results.append((ident, verdicts(ident, cves)))
    doc = json.dumps(document(a.elf, results, prefixes), indent=2)
    if a.o:
        open(a.o, "w").write(doc)
    else:
        print(doc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
