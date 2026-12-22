"""Build src/binsbom/openworld/data/go_background.*.xz from Go ELF files.

    python scripts/build_go_background.py GO_BACKGROUND.json OUT.xz

GO_BACKGROUND.json lists the files (`files`, `sha256`), as written by openworld_round.py `gobg`.
Kept: of each file's printable runs, only the parts covered by 10-byte windows that occur in at least
two of the files. A literal (>= 10 printable bytes) found in two or more files has every window in two
or more files, so its count is exact; one found in a single file may be dropped, and counts 0 and 1
weigh the same (1 / max(df, 1)). Decisions are therefore the same as with the full files.
"""
from __future__ import annotations

import hashlib
import json
import lzma
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from binsbom.openworld.gofile import GO_MIN_LEN, search_space  # noqa: E402

RUN = re.compile(rb"[\t\x20-\x7e]{%d,}" % GO_MIN_LEN)


def reduce_blobs(blobs: list[bytes]) -> list[bytes]:
    n = GO_MIN_LEN
    runs = [sorted(set(RUN.findall(b))) for b in blobs]
    seen: set[bytes] = set()
    multi: set[bytes] = set()
    for rs in runs:
        mine = {r[i:i + n] for r in rs for i in range(len(r) - n + 1)}
        multi |= mine & seen
        seen |= mine
    out = []
    for rs in runs:
        keep = set()
        for r in rs:
            start = None
            for i in range(len(r) - n + 1):
                if r[i:i + n] in multi:
                    start = i if start is None else start
                elif start is not None:
                    keep.add(r[start:i + n - 1])
                    start = None
            if start is not None:
                keep.add(r[start:])
        out.append(b"\0".join(sorted(keep)))
    return out


def main(argv: list[str]) -> int:
    spec, out = json.loads(Path(argv[0]).read_text()), Path(argv[1])
    data = [Path(p).read_bytes() for p in spec["files"]]
    if [hashlib.sha256(d).hexdigest() for d in data] != spec["sha256"]:
        raise SystemExit("files differ from the recorded sha256")
    out.write_bytes(lzma.compress(b"\1".join(reduce_blobs([search_space(d) for d in data])), preset=6))
    print(len(data), "files,", out.stat().st_size, "bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
