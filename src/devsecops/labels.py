"""The pipeline's vocabulary: property names and the values that drive decisions.

Single source: the gate's fail-closed rule compares provenance strings, so a value
spelled differently in two modules would silently change a verdict. Every module
imports these names instead of writing the strings.

No imports: the report job runs gate/drift/buildinfo from a bare Python with no
third-party packages installed.
"""
NS = "devsecops:"

# property names that later steps read back
P_ORIGIN = NS + "origin"
P_PROVENANCE = NS + "version_provenance"
P_CORROBORATED_BY = NS + "corroborated_by"
P_LOADS = NS + "also_loads"          # soname of an outside library of the named project (linked.py)

# devsecops:origin values: who produced a component
ORIGIN_PRESENCE = "binsbom-presence"       # static library found inside an ELF; no version
ORIGIN_BUILD_RECORD = "build-record"       # self-reported linker map + dpkg (buildinfo.py)
ORIGIN_CRYPTO = "crypto-constants"         # experimental CBOM

# devsecops:version_provenance values: where a component's version came from
PROV_PACKAGE_METADATA = "package-metadata"        # package DB, lockfile, build metadata
PROV_BINARY_HEURISTIC = "binary-heuristic"        # version string read from a binary
PROV_UNKNOWN = "unknown"                          # no cataloger recorded
PROV_BUILD_RECORD = "build-record-unverified"     # recorded inside a build the PR controls
PROV_NONE = "none"                                # presence: no version at all

# Provenances whose Grype matches only warn. Anything else, including a value not
# listed here or no provenance at all, keeps blocking: the gate fails closed.
WARN_ONLY_PROVENANCE = frozenset({PROV_BINARY_HEURISTIC, PROV_UNKNOWN, PROV_BUILD_RECORD})

# names kept for existing imports
ORIGIN_PROP = P_ORIGIN
ORIGIN = ORIGIN_PRESENCE
