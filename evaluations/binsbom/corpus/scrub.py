"""Overwrite every occurrence of the library version string with same-length
filler, simulating a vendor build whose banner strings were removed."""
import sys
src, dst, version = sys.argv[1], sys.argv[2], sys.argv[3].encode()
data = open(src, "rb").read()
n = data.count(version)
open(dst, "wb").write(data.replace(version, b"x" * len(version)))
print(f"{dst}: scrubbed {n} occurrence(s)", file=sys.stderr)
