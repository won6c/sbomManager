"""Scrubbed variant for the external pilot: overwrite the normalized upstream version string only inside
non-executable sections, then validate. usage: scrub.py <stripped> <out> <version> <banner-regex|->
Exit 0 and print 'ok n' when valid; exit 2 and print the reason when not (that observation is dropped)."""
import hashlib, re, sys
from elftools.elf.elffile import ELFFile
from elftools.elf.constants import SH_FLAGS

src, dst, version, banner = sys.argv[1], sys.argv[2], sys.argv[3].encode(), sys.argv[4]
data = bytearray(open(src, "rb").read())
with open(src, "rb") as f:
    secs = [(s["sh_offset"], s["sh_size"], bool(s["sh_flags"] & SH_FLAGS.SHF_EXECINSTR))
            for s in ELFFile(f).iter_sections() if s["sh_type"] != "SHT_NOBITS" and s["sh_size"]]
execs = [(o, n) for o, n, x in secs if x]
before = [hashlib.sha256(bytes(data[o:o + n])).hexdigest() for o, n in execs]
n = 0
for o, size, x in secs:
    if x:
        continue
    chunk = bytes(data[o:o + size])
    n += chunk.count(version)
    data[o:o + size] = chunk.replace(version, b"x" * len(version))
after = [hashlib.sha256(bytes(data[o:o + size])).hexdigest() for o, size in execs]
if before != after:
    print("exec sections changed"); sys.exit(2)
if banner != "-" and re.search(banner.encode(), bytes(data)):
    print("banner still matches"); sys.exit(2)
open(dst, "wb").write(data)
print("ok", n)
