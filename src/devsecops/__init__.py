"""Static-analysis DevSecOps pipeline around standard tools.

Standard tools do the work (Semgrep, Syft, Grype, ...). This package adds:

- presence.py  static libraries inside ELF files that the package-based SBOM misses
               (binsbom identification, presence only: no version, no CVE)
- merge.py     the artifact SBOM = Syft's SBOM + those components, plus the
               subset Grype may see
- drift.py     source SBOM vs artifact SBOM, classified by origin
- gate.py      PR gate over Grype results
- plugins.py   analyzer plugins: one config entry each, a status envelope,
               SARIF / CycloneDX outputs checked before aggregation
"""
