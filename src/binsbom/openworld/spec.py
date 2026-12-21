"""Every operational constant of the open-world path, in one place.

These are frozen (plan §3.1 step 1) before any sample is drawn: the freeze record
stores this file's sha256. Changing a value after that invalidates the measurement.
"""
from __future__ import annotations

# --- archive reading (plan §4) -------------------------------------------------
MAX_MEMBERS = 200_000              # members in one tar stream
MAX_MEMBER_BYTES = 256 << 20       # one member, decompressed
MAX_TOTAL_BYTES = 4 << 30          # one archive, decompressed
MAX_SOURCE_FILE_BYTES = 8 << 20    # one C/C++ file read from an .orig tarball
MAX_ARCHIVE_SECONDS = 600          # wall time to stream one archive
SOURCE_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".inc")

# --- network (plan §2.2) -------------------------------------------------------
ALLOWED_HOSTS = ("deb.debian.org", "snapshot.debian.org")
MAX_DOWNLOAD_BYTES = 512 << 20     # one file
DOWNLOAD_TIMEOUT_SECONDS = 300     # one file, whole transfer
CONNECT_TIMEOUT_SECONDS = 30
DOWNLOAD_RETRIES = 3               # attempts after the first, same URL

# --- proposal (plan §2.2 step 1) -----------------------------------------------
TOP_CANDIDATES = 5

# --- development grid (plan §3.1 step 5) ---------------------------------------
GRID_D = (5, 10, 20)               # deny strings with df > D
GRID_K = (2, 3, 5)                 # distinct full matches required
GRID_THETA = ("1/2", "1", "2", "4", "8")   # Fractions: sum of weights required

# --- failure classes (abstain reasons) -----------------------------------------
FAILURES = (
    "not-elf",             # bytes are not a parsable ELF
    "no-strings",          # ELF has no string ranges / no strings
    "no-proposal",         # no proposal rule fired
    "unmapped",            # proposals fired but no token maps to a source package
    "no-orig",             # candidate is a native package (no upstream tarball)
    "download-failed",     # fetch failed after the retries
    "verify-failed",       # sha256 or signature mismatch
    "unsupported-format",  # compression or archive format not read
    "cap-exceeded",        # any limit above
    "not-corroborated",    # candidates fetched, none passed k and theta
)
