"""SBOM model (Syft: syft/pkg.Package, syft/artifact.Relationship).

Unlike Syft, a package found inside an executable is tied to that file: the
same zlib statically linked into two programs is two components, because
each copy has its own version and its own set of linked functions.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Evidence:
    cataloger: str       # which cataloger produced it
    technique: str       # CycloneDX evidence technique
    confidence: float    # 0..1
    detail: str
    offset: int | None = None


@dataclass
class Package:
    name: str
    versions: list[str]              # candidate set; one element = exact
    location: str                    # file the package is in (or is)
    kind: str = "library"            # library | application | os-package
    purl: str | None = None
    cpe: str | None = None
    evidence: list[Evidence] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)  # cataloger-specific (e.g. fingerprint result)

    @property
    def ref(self) -> str:
        return f"{self.name}@{'|'.join(self.versions) or '?'}#{self.location}"

    @property
    def found_by(self) -> list[str]:
        return sorted({e.cataloger for e in self.evidence})


@dataclass(frozen=True)
class Relationship:
    source: str      # ref or file path
    target: str
    type: str        # contains | dependency-of | evident-by
