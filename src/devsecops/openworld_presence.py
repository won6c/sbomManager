"""Open-world presence: name what built each ELF file without a hand-made fingerprint DB.

binsbom's fingerprint DB only finds the libraries it was built from (closed world).
This step proposes a name from the file itself, and with a pack also from a table of strings generated from every
Debian source that ships a program or library. Engine 6 (default with `--pack`) is engine 5 plus the role of its name; engine 5 is engine 4 plus that table: a source
that shares many rare strings with the file is proposed too, and a name found in a string must explain at least 5% of
the file's telling strings. The pack holds hashes only and needs no network (binsbom.openworld.pack); for Go files and
sources outside it, give `--cache` as well. Engine 4 (default without a pack) is engine 3 plus: for a Go binary, the
build path in `.go.buildinfo`, checked against Go literals; a rule that accepts small sources on a share
of their literals; and a short table of hosts and frameworks a plugin is not named after. Engine 3: first the name a language
runtime requires a loadable module to export (`R_init_<pkg>`, `PyInit_<mod>`, `Init_<name>`,
`boot_<A>__<B>`, a GHC `libHS<pkg>-…` SONAME), then engine 2's tiers; it also reads Perl XS, Cython and
Haskell sources in the upstream check. Engine 2: the DT_SONAME of a shared library, then the five
v1 rules (source paths, banners, copyright lines, error prefixes, user agents), then any word of its strings that names a Debian source package, minus words common in
a background of 2,000 popular packages; engine 1: the five rules only — maps it to a Debian
source package by rule, then checks that the upstream source of that package contains other literals
found in the file — never the strings that named it. See src/binsbom/openworld/.

The role says what the name claims: `built-from`, or only `contains` when it explains less than a fifth of the file's
telling strings (a library linked into another program). On a system whose os-release says `ID=debian` both are components.
Elsewhere only `built-from` is; `contains` is listed as `similar` (evaluations/presence8/RESULTS_presence8.md).

A file that an OS package installed and that still has the package's checksum is already in the SBOM under that package. A
name found in it is listed under `packaged`, not as a component. If its bytes changed, the name stays a component.
A `contains` name whose library the file also loads from outside says so in a property (devsecops.linked).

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
import sys
from collections.abc import Mapping
from dataclasses import replace
from fractions import Fraction
from pathlib import Path

from binsbom.openworld import core
from binsbom.openworld.corroborate import Params, Unavailable
from binsbom.openworld.debian import Sources
from binsbom.openworld.engine import UpstreamLiterals, identify_bytes
from binsbom.openworld.fetch import Archive, FetchError
from binsbom.openworld.gofile import GoBackground, UpstreamLiteralsGo
from binsbom.openworld.pack import GO_FILE, Background, Pack
from binsbom.openworld.propose2 import Settings, identify_bytes_v2
from binsbom.openworld.propose3 import TIES3, Settings3, UpstreamLiterals3, identify_bytes_v3
from binsbom.openworld.role import BUILT_FROM, CONTAINS, role
from binsbom.source import open_source

from . import labels as L
from .catalog import unchanged_os_files
from .jsonio import write_json
from .linked import Linker

# The setting presence2 selected on its dev split by the frozen rule and then measured once on the
# test split (evaluations/presence2/RESULTS_presence2.md). Measured only under that condition.
DEFAULT = Params(5, 5, Fraction(8))
# Engine 2's proposal setting, selected on presence3's dev2 and measured once on its test2
# (evaluations/presence3/RESULTS_presence3.md), with the generic table built for that snapshot.
DEFAULT_V2 = Settings(DEFAULT, G=10, N=10, tie="weight")
# Engine 3: presence4 selected tie=weight, veto=off on its dev3 (all six points equal) and measured it
# once on test3 (evaluations/presence4/RESULTS_presence4.md).
DEFAULT_V3 = Settings3(DEFAULT_V2, tie="weight", veto=False)
# Engine 4: core.ENGINES[4]; presence5 selected the small-source ratio on its dev4 and measured the engine
# once on test4 (evaluations/presence5/RESULTS_presence5.md).
# Engine 5: core.ENGINES[5], measured once on test5 (evaluations/presence6/RESULTS_presence6.md).
# Engine 6: engine 5's names with a role (binsbom.openworld.role; evaluations/presence8/RESULTS_presence8.md).
P_ROLE = "devsecops:openworld_role"
DATA = Path(__file__).resolve().parents[1] / "binsbom" / "openworld" / "data"
GENERIC = DATA / "generic_words.bookworm-20261220T204557Z.tsv"
GO_BACKGROUND = DATA / "go_background.bookworm-20261220T204557Z.xz"


def load_generic(path: Path) -> dict[str, int]:
    out = {}
    for line in path.read_text().splitlines():
        w, c = line.split("\t")
        out[w] = int(c)
    return out


class _Offline:
    def open(self, url, timeout):
        raise FetchError("download-failed", "offline: rerun with --fetch to download " + url)


class DfFile(Background):
    """The background table written by evaluations/presence2/harness.py (keys u64, counts u32)."""

    def __init__(self, path: Path):
        raw = path.read_bytes()
        n = len(raw) // 12
        keys, counts = array.array("Q"), array.array("I")
        keys.frombytes(raw[:8 * n])
        counts.frombytes(raw[8 * n:])
        super().__init__(keys, counts)


def with_fallback(pack: Pack, other=None):
    """The pack's provider; a source outside the pack goes to `other` when there is one."""
    def literals_for(source: str):
        try:
            return pack.literals_for(source)
        except Unavailable as e:
            if other is None or e.reason != "not-indexed":
                raise
        return other(source)
    return literals_for


def _no_go_literals(source: str):
    raise Unavailable(GO_FILE, source)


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


def os_id(res) -> str | None:
    """`ID` of the source's os-release file (lower case); None when there is none."""
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        real = res.resolve(p)
        if real:
            for line in res.by_path(real).read().decode("utf-8", "replace").splitlines():
                if line.startswith("ID="):
                    return line[3:].strip().strip("\"'").lower() or None
    return None


def hints_outside_debian(r: dict) -> dict:
    """Which names are components is set by two pre-registered tests on Alpine files. On a system that says it is Debian: all.
    Elsewhere, or when unknown: `built-from` names (presence8: given to 11.0% of files whose project Debian lacks, limit
    15%); `contains` names are listed as "similar to" hints."""
    kept, similar = [], []
    for c in r["components"]:
        said = next(x["value"] for x in c["properties"] if x["name"] == P_ROLE)
        if r["os_id"] == "debian" or said == BUILT_FROM:
            kept.append(c)
        else:
            similar.append({"path": c["evidence"]["occurrences"][0]["location"], "similar_to": c["name"], "role": said,
                            "why": c["evidence"]["identity"][0]["methods"][0]["value"]})
    return {**r, "components": kept, "similar": similar}


def note_linked(r: dict) -> dict:
    """Say on a `contains` name that the file also loads that project's library from outside (devsecops.linked)."""
    with open_source(r["source"]) as res:
        linker = Linker(res)
        for c in r["components"]:
            if any(x["name"] == P_ROLE and x["value"] == CONTAINS for x in c["properties"]):
                lib = linker.provider(c["evidence"]["occurrences"][0]["location"], c["name"])
                c["properties"] += [{"name": L.P_LOADS, "value": lib}] if lib else []
    return r


def set_aside_packaged(r: dict) -> dict:
    """Move names found in unchanged files of OS packages from `components` to `packaged`. Files without a name, and hints,
    say which package installed them, so that what is left is the files nothing explains."""
    where = lambda c: c["evidence"]["occurrences"][0]["location"]        # noqa: E731
    with open_source(r["source"]) as res:
        owner = unchanged_os_files(res, {where(c) for c in r["components"]}
                                   | {x["path"] for k in ("abstained", "similar") for x in r.get(k, [])})
    said = {k: [{**x, "package": owner[x["path"]]} if x["path"] in owner else x for x in r[k]]
            for k in ("abstained", "similar") if k in r}
    return {**r, **said, "components": [c for c in r["components"] if where(c) not in owner],
            "packaged": [{"path": where(c), "name": c["name"], "package": owner[where(c)],
                          **{"role": x["value"] for x in c["properties"] if x["name"] == P_ROLE}}
                         for c in r["components"] if where(c) in owner]}


def decide_with_role(data: bytes, cfg: core.Config, sources, literals_for, df, generic, go_literals_for, go_bg, index):
    """Engine 6: (engine 5's decision, role and share of its name)."""
    f = core.facts(data, with_exports=True, with_go=True)
    if f is None:
        return core.identify(data, cfg, sources, literals_for, df, generic), (None, None)
    d = core.decide(f, cfg, sources, literals_for, df, generic, go_literals_for, go_bg, index)
    return d, role(f, d, index)


def scan(source: str, sources: Sources, literals_for, df: Mapping, params: Params,
         v2: Settings | None = None, generic: Mapping[str, int] | None = None,
         v3: Settings3 | None = None, v4: core.Config | None = None,
         go_literals_for=None, go_bg: GoBackground | None = None, index=None) -> dict:
    """Engine 4 with `v4` (it also needs the Go provider and background), engine 6 with `v4` and the string index, else engine 3 with `v3` if given, else engine 2 with `v2`, else engine 1 (`params`). Engines 3 and
    4 expect `literals_for` to read the v3 source languages (UpstreamLiterals3)."""
    out = {"components": [], "abstained": [], "elf_files_scanned": 0}
    with open_source(source) as res:
        out["os_id"] = os_id(res)
        for f in res.elf_files():
            out["elf_files_scanned"] += 1
            data = f.read()
            said = share = None
            if index is not None:
                d, (said, share) = decide_with_role(data, v4, sources, literals_for, df, generic or {}, go_literals_for, go_bg, index)
            elif v4 is not None:
                d = core.identify(data, v4, sources, literals_for, df, generic or {},
                                  go_literals_for=go_literals_for, go_bg=go_bg)
            elif v3 is not None:
                d = identify_bytes_v3(data, sources, literals_for, df, generic or {}, v3)
            elif v2 is not None:
                d = identify_bytes_v2(data, sources, literals_for, df, generic or {}, v2)
            else:
                d = identify_bytes(data, sources, literals_for, df, params)
            if d.top_b:
                c = component(f.location.path, f.sha256, d)
                if said:
                    c["properties"].append({"name": P_ROLE, "value": said})
                if share is not None:
                    c["properties"].append({"name": "devsecops:openworld_share", "value": f"{float(share):.3f}"})
                out["components"].append(c)
            else:
                out["abstained"].append({"path": f.location.path, "reason": d.abstain_b,
                                         "proposal_only": d.top_a})
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="devsecops.openworld_presence")
    ap.add_argument("source", help="dir:PATH | tar:PATH | file:PATH")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--pack", type=Path, help="open-world pack: engine 6, offline (README, Open-world pack)")
    ap.add_argument("--snapshot", help="snapshot.debian.org timestamp, e.g. 20261220T204557Z")
    ap.add_argument("--suite", default="bookworm")
    ap.add_argument("--keyring", type=Path, help="debian-archive-keyring.gpg")
    ap.add_argument("--cache", type=Path, help="indexes and literal sets; needed without --pack, with --snapshot and --keyring")
    ap.add_argument("--df", type=Path, help="background table (df.bin); without it every string weighs 1")
    ap.add_argument("--fetch", action="store_true", help="allow HTTPS downloads from Debian")
    ap.add_argument("-D", type=int, default=DEFAULT.D)
    ap.add_argument("-k", type=int, default=DEFAULT.k)
    ap.add_argument("--theta", default=str(DEFAULT.theta))
    ap.add_argument("--engine", type=int, choices=[1, 2, 3, 4, 6], help="default: 6 with --pack, else 4")
    ap.add_argument("--generic", type=Path, default=GENERIC, help="engines 2 to 4: generic-word table (engine 6: the pack's)")
    ap.add_argument("--go-background", type=Path, default=GO_BACKGROUND, help="engines 4 and 6: Go string background")
    ap.add_argument("-G", type=int, default=DEFAULT_V2.G)
    ap.add_argument("-N", type=int, default=DEFAULT_V2.N)
    ap.add_argument("--tie", choices=list(TIES3), default=DEFAULT_V3.tie, help="ratio: engines 3 and up only")
    ap.add_argument("--veto", action=argparse.BooleanOptionalAction, default=DEFAULT_V3.veto,
                    help="engines 3 and up: abstain when a declared self-name is rejected")
    a = ap.parse_args(argv)
    a.engine = a.engine or (6 if a.pack else 4)
    if (a.engine == 6) != bool(a.pack):
        ap.error("--engine 6 and --pack go together")
    if (a.cache or not a.pack) and not (a.cache and a.snapshot and a.keyring):
        ap.error("--cache, --snapshot and --keyring are needed together" + ("" if a.pack else " (or give --pack)"))
    if a.pack and a.df:
        ap.error("--df is part of the pack")
    if a.tie == "ratio" and a.engine < 3:
        ap.error("--tie ratio needs --engine 3 or higher")
    if a.veto and a.engine < 3:
        ap.error("--veto needs --engine 3 or higher")
    kw = {} if a.fetch else {"opener": _Offline(), "retries": 0}
    p = Params(a.D, a.k, Fraction(a.theta))
    up = None
    if a.cache:
        archive = Archive(a.snapshot, a.suite, a.keyring, a.cache / "archive", **kw)
        sources = Sources(archive.index("main/source/Sources.xz"))
    if a.engine == 6:
        pack = Pack.load(a.pack)
        if a.D != pack.D:
            ap.error(f"the pack fixes -D {pack.D}")
        if a.cache and (a.snapshot, a.suite) != (pack.meta["snapshot"], pack.meta["suite"]):
            ap.error(f"the pack was built from {pack.meta['suite']} {pack.meta['snapshot']}")
        up = UpstreamLiterals3(archive, sources, cache_dir=a.cache / "literals3") if a.cache else None
        go = UpstreamLiteralsGo(archive, sources, cache_dir=a.cache / "literals_go") if a.cache else _no_go_literals
        cfg = replace(core.ENGINES[5], params=p, G=a.G, N=a.N, tie=a.tie, veto=a.veto)
        r = scan(a.source, pack.sources, with_fallback(pack, up), pack.df, p, None, pack.generic, None, cfg,
                 go_literals_for=go, go_bg=GoBackground.load(a.go_background), index=pack.index)
        params = {"engine": 6, "D": a.D, "k": a.k, "theta": a.theta, "G": a.G, "N": a.N, "tie": a.tie, "veto": a.veto,
                  "pack": pack.meta, "fallback": "none" if not a.cache else "fetch" if a.fetch else "cache"}
        write_json(a.out, set_aside_packaged(note_linked({"source": a.source, "snapshot": pack.meta["snapshot"],
                                              "suite": pack.meta["suite"], "params": params, **hints_outside_debian(r)})))
        return 0
    if a.engine == 4:
        print("openworld_presence: engine 4 (no --pack: fewer names, see README)", file=sys.stderr)
    if a.engine >= 3:
        up = UpstreamLiterals3(archive, sources, cache_dir=a.cache / "literals3")
    else:
        up = UpstreamLiterals(archive, sources, cache_dir=a.cache / "literals")
    df = DfFile(a.df) if a.df else {}
    v2 = Settings(p, a.G, a.N, a.tie) if a.engine >= 2 else None
    v3 = Settings3(v2, a.tie, a.veto) if a.engine == 3 else None
    v4, go = None, {}
    if a.engine == 4:
        v4 = replace(core.ENGINES[4], params=p, G=a.G, N=a.N, tie=a.tie, veto=a.veto)
        go = {"go_literals_for": UpstreamLiteralsGo(archive, sources, cache_dir=a.cache / "literals_go"),
              "go_bg": GoBackground.load(a.go_background)}
    r = scan(a.source, sources, up, df, p, v2 if a.engine == 2 else None,
             load_generic(a.generic) if v2 else None, v3, v4, **go)
    params = {"engine": a.engine, "D": a.D, "k": a.k, "theta": a.theta,
              **({"G": a.G, "N": a.N, "tie": a.tie} if v2 else {}), **({"veto": a.veto} if a.engine >= 3 else {}),
              **({"exclude": v4.exclude, "ratio": [v4.ratio[0], str(v4.ratio[1])]} if v4 else {})}
    write_json(a.out, set_aside_packaged({"source": a.source, "snapshot": a.snapshot, "suite": a.suite, "params": params, **r}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
