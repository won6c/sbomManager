"""Alpine package database (Syft: apk-db-cataloger). Packages the
distribution installed, and which files each one owns."""
from __future__ import annotations

from ..model import Evidence, Package

NAME = "apk-db-cataloger"
DB_PATHS = ("/lib/apk/db/installed",)


def parse(text: str):
    for block in text.split("\n\n"):
        fields, files, cur_dir = {}, [], ""
        for line in block.splitlines():
            if len(line) < 2 or line[1] != ":":
                continue
            k, v = line[0], line[2:]
            if k == "F":
                cur_dir = v
            elif k == "R":
                files.append(f"/{cur_dir}/{v}" if cur_dir else f"/{v}")
            else:
                fields.setdefault(k, v)
        if "P" in fields and "V" in fields:
            yield fields, files


def catalog(resolver):
    pkgs = []
    for path in DB_PATHS:
        f = resolver.by_path(path)
        if f is None:
            continue
        for fields, files in parse(f.read().decode("utf-8", "replace")):
            name, ver = fields["P"], fields["V"]
            upstream = ver.rsplit("-r", 1)[0]
            pkgs.append(Package(
                name=name, versions=[upstream], location=path, kind="os-package",
                purl=f"pkg:apk/alpine/{name}@{ver}" + (f"?arch={fields['A']}" if "A" in fields else ""),
                evidence=[Evidence(NAME, "manifest-analysis", 1.0, f"{path}: P:{name} V:{ver}")],
                metadata={"files": files, "release": ver, "origin": fields.get("o")}))
    return pkgs, []
