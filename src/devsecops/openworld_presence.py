"""Open-world presence: name what built each ELF file without a fingerprint DB.

binsbom's fingerprint DB only finds the libraries it was built from (closed world).
This step proposes a name from the file itself — engine 3 (default): first the name a language
runtime requires a loadable module to export (`R_init_<pkg>`, `PyInit_<mod>`, `Init_<name>`,
`boot_<A>__<B>`, a GHC `libHS<pkg>-…` SONAME), then engine 2's tiers; it also reads Perl XS, Cython and
Haskell sources in the upstream check. Engine 2: the DT_SONAME of a shared library, then the five
v1 rules (source paths, banners, copyright lines, error prefixes, user agents), then any word of its strings that names a Debian source package, minus words common in
a background of 2,000 popular packages; engine 1: the five rules only — maps it to a Debian
source package by rule, then checks that the upstream source of that package contains other literals
found in the file — never the strings that named it. See src/binsbom/openworld/.

Output components follow presence.py: `devsecops:origin = binsbom-presence` (kept away
from version matching by merge.py), no version, `devsecops:match_method = open-world`.
Only the corroborated top-1 is a component; other corroborated names are listed as
`devsecops:unconfirmed_candidates`. Files with no corroborated name are recorded with
the reason, not reported.

Network is off unless `--fetch`: then only HTTPS to deb.debian.org / snapshot.debian.org,
signed indexes, sha256-checked files (fetch.py). Without it, only the local cache is used.
"""
from __future__ import annotations

import argparse
import array
import bisect
from collections.abc import Mapping
from fractions import Fraction
from pathlib import Path

from binsbom.openworld.corroborate import Params
from binsbom.openworld.debian import Sources
from binsbom.openworld.engine import UpstreamLiterals, identify_bytes
from binsbom.openworld.fetch import Archive, FetchError
from binsbom.openworld.propose2 import Settings, identify_bytes_v2
from binsbom.openworld.propose3 import TIES3, Settings3, UpstreamLiterals3, identify_bytes_v3
from binsbom.source import open_source

from . import labels as L
from .jsonio import write_json

# The setting presence2 selected on its dev split by the frozen rule and then measured once on the
# test split (evaluations/presence2/RESULTS_presence2.md). Measured only under that condition.
DEFAULT = Params(5, 5, Fraction(8))
# Engine 2's proposal setting, selected on presence3's dev2 and measured once on its test2
# (evaluations/presence3/RESULTS_presence3.md), with the generic table built for that snapshot.
DEFAULT_V2 = Settings(DEFAULT, G=10, N=10, tie="weight")
# Engine 3: presence4 selected tie=weight, veto=off on its dev3 (all six points equal) and measured it
# once on test3 (evaluations/presence4/RESULTS_presence4.md).
DEFAULT_V3 = Settings3(DEFAULT_V2, tie="weight", veto=False)
GENERIC = Path(__file__).resolve().parents[1] / "binsbom" / "openworld" / "data" / \
    "generic_words.bookworm-20261220T204557Z.tsv"


def load_generic(path: Path) -> dict[str, int]:
    out = {}
    for line in path.read_text().splitlines():
        w, c = line.split("\t")
        out[w] = int(c)
    return out


class _Offline:
    def open(self, url, timeout):
        raise FetchError("download-failed", "offline: rerun with --fetch to download " + url)


class DfFile(Mapping):
    """The background table written by evaluations/presence2/harness.py (keys u64, counts u32)."""

    def __init__(self, path: Path):
        raw = path.read_bytes()
        n = len(raw) // 12
        self._k, self._c = array.array("Q"), array.array("I")
        self._k.frombytes(raw[:8 * n])
        self._c.frombytes(raw[8 * n:])

    def __getitem__(self, key: bytes) -> int:
        x = int.from_bytes(key, "big")
        i = bisect.bisect_left(self._k, x)
        if i < len(self._k) and self._k[i] == x:
            return self._c[i]
        raise KeyError(key)

    def __iter__(self):
        return (x.to_bytes(8, "big") for x in self._k)

    def __len__(self) -> int:
        return len(self._k)


def _why(c) -> str:
    if getattr(c, "string", None):
        return c.string.decode("ascii", "replace")[:80]
    return c.token


def component(path: str, sha256: str, d) -> dict:
    check = next(c for c in d.checks if c.candidate.source == d.top_b)
    ev = [s.decode("ascii", "replace") for s in d.evidence[:10]]
    return {
        "type": "library",
        "bom-ref": f"openworld:{d.top_b}#{path}",
        "name": d.top_b,
        "purl": f"pkg:generic/{d.top_b}",          # no version: nothing may match it by version
        "evidence": {
            "identity": [{"field": "name", "methods": [{
                "technique": "binary-analysis", "confidence": 0.5,
                "value": f"proposed by {check.candidate.rule} ({_why(check.candidate)!r}); "
                         f"{len(check.matched)} upstream literals found in the file"}]}],
            "occurrences": [{"location": path}],
        },
        "properties": [
            {"name": L.P_ORIGIN, "value": L.ORIGIN_PRESENCE},
            {"name": "devsecops:match_method", "value": "open-world"},
            {"name": "devsecops:file_sha256", "value": sha256},
            {"name": "devsecops:version_status", "value": "unknown"},
            {"name": "devsecops:openworld_rule", "value": check.candidate.rule},
            {"name": "devsecops:openworld_matched", "value": str(len(check.matched))},
            {"name": "devsecops:openworld_weight", "value": str(check.weight)},
            {"name": "devsecops:openworld_evidence_sample", "value": " | ".join(ev)},
            *([{"name": "devsecops:unconfirmed_candidates", "value": ",".join(d.unconfirmed)}] if d.unconfirmed else []),
            *([{"name": "devsecops:openworld_residue", "value": f"{d.residue:.3f}"}] if d.residue is not None else []),
        ],
    }


def scan(source: str, sources: Sources, literals_for, df: Mapping, params: Params,
         v2: Settings | None = None, generic: Mapping[str, int] | None = None,
         v3: Settings3 | None = None) -> dict:
    """Engine 3 with `v3` if given, else engine 2 with `v2`, else engine 1 (`params`). Engine 3 expects
    `literals_for` to read the v3 source languages (UpstreamLiterals3)."""
    res = open_source(source)
    out = {"components": [], "abstained": [], "elf_files_scanned": 0}
    for f in res.elf_files():
        out["elf_files_scanned"] += 1
        data = f.read()
        if v3 is not None:
            d = identify_bytes_v3(data, sources, literals_for, df, generic or {}, v3)
        elif v2 is not None:
            d = identify_bytes_v2(data, sources, literals_for, df, generic or {}, v2)
        else:
            d = identify_bytes(data, sources, literals_for, df, params)
        if d.top_b:
            out["components"].append(component(f.location.path, f.sha256, d))
        else:
            out["abstained"].append({"path": f.location.path, "reason": d.abstain_b,
                                     "proposal_only": d.top_a})
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="devsecops.openworld_presence")
    ap.add_argument("source", help="dir:PATH | tar:PATH | file:PATH")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--snapshot", required=True, help="snapshot.debian.org timestamp, e.g. 20261220T204557Z")
    ap.add_argument("--suite", default="bookworm")
    ap.add_argument("--keyring", required=True, type=Path, help="debian-archive-keyring.gpg")
    ap.add_argument("--cache", required=True, type=Path, help="indexes and literal sets")
    ap.add_argument("--df", type=Path, help="background table (df.bin); without it every string weighs 1")
    ap.add_argument("--fetch", action="store_true", help="allow HTTPS downloads from Debian")
    ap.add_argument("-D", type=int, default=DEFAULT.D)
    ap.add_argument("-k", type=int, default=DEFAULT.k)
    ap.add_argument("--theta", default=str(DEFAULT.theta))
    ap.add_argument("--engine", type=int, choices=[1, 2, 3], default=3)
    ap.add_argument("--generic", type=Path, default=GENERIC, help="engines 2 and 3: generic-word table")
    ap.add_argument("-G", type=int, default=DEFAULT_V2.G)
    ap.add_argument("-N", type=int, default=DEFAULT_V2.N)
    ap.add_argument("--tie", choices=list(TIES3), default=DEFAULT_V3.tie, help="ratio: engine 3 only")
    ap.add_argument("--veto", action=argparse.BooleanOptionalAction, default=DEFAULT_V3.veto,
                    help="engine 3: abstain when a declared self-name is rejected")
    a = ap.parse_args(argv)
    if a.tie == "ratio" and a.engine != 3:
        ap.error("--tie ratio needs --engine 3")
    if a.veto and a.engine != 3:
        ap.error("--veto needs --engine 3")
    kw = {} if a.fetch else {"opener": _Offline(), "retries": 0}
    archive = Archive(a.snapshot, a.suite, a.keyring, a.cache / "archive", **kw)
    sources = Sources(archive.index("main/source/Sources.xz"))
    if a.engine == 3:
        up = UpstreamLiterals3(archive, sources, cache_dir=a.cache / "literals3")
    else:
        up = UpstreamLiterals(archive, sources, cache_dir=a.cache / "literals")
    df = DfFile(a.df) if a.df else {}
    p = Params(a.D, a.k, Fraction(a.theta))
    v2 = Settings(p, a.G, a.N, a.tie) if a.engine >= 2 else None
    v3 = Settings3(v2, a.tie, a.veto) if a.engine == 3 else None
    r = scan(a.source, sources, up, df, p, None if v3 else v2, load_generic(a.generic) if v2 else None, v3)
    params = {"engine": a.engine, "D": a.D, "k": a.k, "theta": a.theta,
              **({"G": a.G, "N": a.N, "tie": a.tie} if v2 else {}), **({"veto": a.veto} if v3 else {})}
    write_json(a.out, {"source": a.source, "snapshot": a.snapshot, "suite": a.suite, "params": params, **r})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
