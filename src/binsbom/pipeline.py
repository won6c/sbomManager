"""Source -> catalogers -> merge -> vulnerability verdicts (Syft builds the
SBOM, Grype matches it; here both run in one pass because the verdict needs
the binary evidence the SBOM was built from)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .catalogers import apk_db, elf_deps, elf_note, fingerprint, version_string
from .identify import Identification, Verdict, load_cves, verdicts
from .model import Package, Relationship
from .source import Resolver
from .versions import key


@dataclass
class SBOM:
    source: str
    files: dict[str, dict]                    # path -> {sha256, size, linkage, needed}
    packages: list[Package]
    relationships: list[Relationship]
    vulnerabilities: dict[str, list[Verdict]] = field(default_factory=dict)  # package ref -> verdicts


def _reconcile(fp: Package, other: Package) -> list[str]:
    """Versions when the fingerprint and a declared version (string, note)
    disagree. A fingerprint can only say "the same code as release X of the
    DB"; a declared version the DB has never fingerprinted is believed, since
    the code of an unseen release looks like its nearest neighbour. A declared
    version the DB does know, but whose code is not what is in the file, is a
    conflict: the string may be quoted text, so the code wins."""
    ident = fp.metadata["identification"]
    in_db = set(ident.known) | set(ident.compiled)
    outside = [v for v in other.versions if v not in in_db]
    if outside:
        fp.metadata.setdefault("notes", []).append(
            f"declared version {','.join(outside)} is not in the fingerprint DB; "
            f"code is closest to {','.join(fp.versions)}")
        return outside
    fp.metadata.setdefault("version_conflict", []).append(
        {"code": fp.versions, "declared": other.versions})
    return fp.versions


def merge(pkgs: list[Package]) -> list[Package]:
    """One package per (file, name). Version candidates are intersected across
    catalogers; disagreements are settled by _reconcile and recorded."""
    by_key: dict[tuple, Package] = {}
    for p in pkgs:
        k = (p.location, p.name)
        if k not in by_key:
            by_key[k] = p
            continue
        m = by_key[k]
        if "identification" in p.metadata and "identification" not in m.metadata:
            m, p = p, m
            by_key[k] = m
            m.evidence, p.evidence = m.evidence, p.evidence
        if m.versions and p.versions:
            both = sorted(set(m.versions) & set(p.versions), key=key)
            if both:
                m.versions = both
            elif "identification" in m.metadata:
                m.versions = _reconcile(m, p)
        elif p.versions:
            m.versions = p.versions
        m.evidence += p.evidence
        m.metadata.update({k2: v for k2, v in p.metadata.items() if k2 not in m.metadata})
        m.purl = m.purl or p.purl
        m.cpe = m.cpe or p.cpe
    out = list(by_key.values())
    for p in out:
        if p.purl and "@" in p.purl:
            p.purl = p.purl.split("@")[0]
        if p.purl and len(p.versions) == 1:
            p.purl += f"@{p.versions[0]}"
        if p.cpe and len(p.versions) == 1:
            parts = p.cpe.split(":")
            parts[5] = p.versions[0]
            p.cpe = ":".join(parts)
    return out


def confidence(p: Package) -> float:
    """Independent catalogers agreeing raise confidence (noisy-or)."""
    miss = 1.0
    for e in p.evidence:
        miss *= 1 - e.confidence
    return round(1 - miss, 3)


def run(resolver: Resolver, entries=None) -> SBOM:
    files = {str(f.location): {"sha256": f.sha256, "size": f.size}
             for f in resolver.elf_files()}
    pkgs, rels = [], []
    for cat in (apk_db.catalog, elf_note.catalog, version_string.catalog):
        p, r = cat(resolver)
        pkgs += p; rels += r
    p, r = fingerprint.catalog(resolver, entries or [])
    pkgs += p; rels += r
    info, r = elf_deps.catalog(resolver)
    rels += r
    for path, i in info.items():
        files[path].update(i)

    os_pkgs = [p for p in pkgs if p.kind == "os-package"]
    pkgs = merge([p for p in pkgs if p.kind != "os-package"]) + os_pkgs
    owner = {fp: o for o in os_pkgs for fp in o.metadata["files"]}
    for p in pkgs:
        if p.kind == "library":
            rels.append(Relationship(p.location, p.ref, "contains"))
            o = owner.get(p.location)
            if o is not None and o.name == p.name:
                # the binary evidence confirms (or contradicts) the package database
                rels.append(Relationship(o.ref, p.ref, "evident-by"))
                if p.versions and o.versions[0] not in p.versions:
                    p.metadata["version_conflict"] = [{"package_db": o.versions, "binary": p.versions}]
    for o in os_pkgs:
        for fp in o.metadata["files"]:
            if resolver.by_path(fp) is not None:
                rels.append(Relationship(o.ref, fp, "contains"))

    vulns = {}
    for p in pkgs:
        if p.kind == "os-package":
            continue      # distro packages carry backports: leave them to a distro-aware matcher
        try:
            cves = load_cves(p.name)
        except FileNotFoundError:
            continue
        ident = p.metadata.get("identification")
        if ident is None:              # version string only: version-based verdicts
            ident = Identification(p.name, p.versions, "string")
        else:
            ident.versions = p.versions
        if p.versions:
            vulns[p.ref] = verdicts(ident, cves)
    return SBOM(resolver.description, files, pkgs, rels, vulns)
