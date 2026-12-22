"""binsbom: SBOM for firmware and static binaries.

  python -m binsbom scan SOURCE [--db DB] [-o table|cyclonedx-json] [--file OUT]
      SOURCE = dir:PATH | file:PATH | tar:PATH | PATH
  python -m binsbom build-db LIB_ROOT LIBRARY -o DB [--profiles ...] [--background A.a ...]
"""
from __future__ import annotations

import argparse
import json
import sys

from . import db as dbmod


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="binsbom")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build-db", help="fingerprint a library built per version and toolchain")
    b.add_argument("lib_root"); b.add_argument("library"); b.add_argument("-o", required=True)
    b.add_argument("--profiles", nargs="*")
    b.add_argument("--background", nargs="*", default=[],
                   help="unrelated libraries; patterns found in them are marked generic")
    m = sub.add_parser("merge-db", help="combine DBs of several libraries")
    m.add_argument("dbs", nargs="+"); m.add_argument("-o", required=True)
    s = sub.add_parser("scan", help="catalog a file, directory or tar and emit an SBOM")
    s.add_argument("source"); s.add_argument("--db")
    s.add_argument("-o", "--output", default="table",
                   help="table | cyclonedx-json | a file name ending in .json (CycloneDX to that file)")
    s.add_argument("--file")
    a = ap.parse_args(argv)

    if a.cmd == "build-db":
        d = dbmod.build(a.lib_root, a.library, a.profiles)
        if a.background:
            dbmod.mark_generic(d, a.background)
        json.dump(d, open(a.o, "w"))
        print(f"{len(d['patterns'])} patterns -> {a.o}", file=sys.stderr)
        return 0
    if a.cmd == "merge-db":
        d = dbmod.merge(*(dbmod.load(p) for p in a.dbs))
        json.dump(d, open(a.o, "w"))
        return 0

    from .pipeline import run
    from .sbom import document, table
    from .source import open_source
    if a.output.endswith(".json"):            # earlier usage: -o sbom.cdx.json
        a.file, a.output = a.output, "cyclonedx-json"
    if a.output not in ("table", "cyclonedx-json"):
        ap.error(f"unknown output {a.output}")
    entries = dbmod.patterns(dbmod.load(a.db)) if a.db else []
    with open_source(a.source) as res:
        sbom = run(res, entries)
    text = table(sbom) if a.output == "table" else json.dumps(document(sbom), indent=2)
    if a.file:
        open(a.file, "w").write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
