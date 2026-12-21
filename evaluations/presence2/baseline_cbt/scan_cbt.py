"""Inside the baseline container: every /in/<id>.elf through cve-bin-tool 3.4's VersionScanner.
One JSON line per file: the (vendor, product, version) triples it reports."""
import hashlib
import json
import os
import shutil
from pathlib import Path

# before cve_bin_tool is imported: its sqlite checker opens this map at import time
cache = Path(os.environ["HOME"]) / ".cache" / "cve-bin-tool"
cache.mkdir(parents=True, exist_ok=True)
shutil.copyfile("/opt/version_map.db", cache / "version_map.db")

from cve_bin_tool.version_scanner import VersionScanner  # noqa: E402

print(json.dumps({"version_map_sha256": hashlib.sha256((cache / "version_map.db").read_bytes()).hexdigest()}),
      flush=True)

vs = VersionScanner()
for p in sorted(Path("/in").glob("*.elf")):
    found = []
    try:
        for r in vs.scan_file(str(p)):
            pi = r.product_info
            found.append([pi.vendor, pi.product, pi.version])
        err = None
    except Exception as e:          # recorded as a failure row, never skipped
        err = f"{type(e).__name__}: {e}"[:300]
    print(json.dumps({"id": p.stem, "products": sorted(map(list, {tuple(f) for f in found})), "error": err}), flush=True)
