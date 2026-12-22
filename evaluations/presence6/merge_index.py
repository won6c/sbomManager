"""WORK/keys/*.u64 -> WORK/index.bin (strings held by at most strindex.MAX_SOURCES sources)."""
import sys
import time
from array import array
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from binsbom.openworld.strindex import MAX_SOURCES, StringIndex          # noqa: E402

work = Path(sys.argv[1])


def reader(p):
    def read():
        a = array("Q")
        a.frombytes(p.read_bytes())
        return a
    return read


t = time.monotonic()
ix = StringIndex.build({p.name[:-4]: reader(p) for p in (work / "keys").glob("*.u64")})
ix.save(work / "index.bin", snapshot="bookworm 20261220T204557Z", max_sources=MAX_SOURCES)
print(f"{len(ix.sources)} sources, {len(ix.keys)} entries, {(work / 'index.bin').stat().st_size / 1e6:.0f} MB, "
      f"{time.monotonic() - t:.0f}s")
