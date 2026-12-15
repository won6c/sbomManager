"""Library/version identification and per-CVE code-presence verdicts."""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from importlib import resources

from . import matcher
from .versions import in_ranges, key

MIN_FUNCTIONS = 3   # distinct matched functions before a library is reported
# A build profile is accepted only if at least one matched function has this
# many fixed bytes. Measured on the corpus: the right profile's largest match
# is >= 2669 bytes, a wrong profile's (held out) <= 173, a negative's <= 45.
MIN_BIG_FUNCTION = 512
# Contradicting pieces tolerated before the match counts as inconsistent.
MAX_CONTRADICTION = 0.01
# Absence of f is not claimed while the library's code range holds unexplained
# bytes amounting to this fraction of f's size: f could be sitting there in a
# form the DB does not know (e.g. a release missing from the DB).
GAP_FRACTION = 0.8
# The version (and the build configuration) count as exact only if no
# unexplained run is this large. Measured: with the release removed from the
# DB the largest run was >= 550 bytes; with it present, mostly tens of bytes.
EXACT_MAX_GAP = 256
_PADDING = {0x00, 0xCC, 0x90}
# Data-only identification (unknown toolchain). Spec-defined tables (CRC-32,
# DEFLATE length/distance codes) are shared by unrelated implementations: the
# libdeflate negative control matched 2 of them. Real zlib binaries in the
# corpus match >= 10. Thresholds were set after that observation; the xz and
# bzip2 negatives were added afterwards and not used to choose them.
MIN_DATA_OBJECTS = 2
MIN_DATA_TABLES = 5



def banners() -> dict[str, re.Pattern]:
    """library -> banner regex from data/<library>_cves.json. Banners are used
    only to narrow a version set, or alone when nothing else matched."""
    out = {}
    for f in resources.files(__package__).joinpath("data").iterdir():
        if f.name.endswith("_cves.json"):
            d = json.loads(f.read_text())
            if d.get("banner"):  # not every library embeds its version
                out[d["library"]] = re.compile(d["banner"].encode())
    return out


@dataclass
class Identification:
    library: str
    versions: list[str]                 # candidate set, ascending
    method: str                         # "fingerprint" | "data" | "string"
    profile: str | None = None
    matched: set[str] = field(default_factory=set)   # function names found
    consistent: bool = False            # one version explains every match
    known: dict[str, set[str]] = field(default_factory=dict)  # version -> names in DB
    absent: set[str] = field(default_factory=set)   # proven absent via missing tables
    compiled: dict[str, set[str]] = field(default_factory=dict)  # version -> every function the matched build defines
    gaps: list[int] = field(default_factory=list)   # unexplained code runs inside the library range
    sizes: dict[str, int] = field(default_factory=dict)  # function -> smallest known size (bytes)
    neighbours: tuple = (None, None)                 # DB versions just below / above the best one
    small_known: dict[str, set[str]] = field(default_factory=dict)  # version -> functions only small patterns exist for
    small_found: set[str] = field(default_factory=set)  # those whose small pattern occurs somewhere in the code

    @property
    def exact(self) -> bool:
        """Every byte of the library's code range is explained by the DB."""
        return (self.method == "fingerprint" and self.consistent
                and not any(g >= EXACT_MAX_GAP for g in self.gaps))

    @property
    def can_prove_absence(self) -> bool:
        return self.method == "fingerprint" and self.consistent


@dataclass
class Verdict:
    cve: str
    state: str          # affected | affected_unverified | not_affected | uncertain
    reason: str
    detail: str = ""


def _best_versions(hits) -> tuple[list[str], int, int]:
    """Versions consistent with the most matched pieces of code.

    A piece is identified by where it matched (offset), not by its name:
    patterns that differ only in masked bytes, or a function renamed between
    releases (mbedtls_sha512_starts_ret -> mbedtls_sha512_starts), can match
    the same bytes, and then they are one piece whose versions are the union.
    Returns (versions, best count, number of pieces)."""
    per_piece: dict = defaultdict(set)
    for p, e, off in hits:
        per_piece[(p.kind, off)] |= set(e["versions"])
    count = Counter(v for vs in per_piece.values() for v in vs)
    if not count:
        return [], 0, 0
    best = max(count.values())
    return sorted((v for v, c in count.items() if c == best), key=key), best, len(per_piece)


def absent_by_tables(entries, lib: str, versions: list[str], data_hits) -> set[str]:
    """Functions that cannot be linked because a table they always reference
    is missing. Only tables that every known toolchain emitted byte-identically
    count, and only references every known toolchain made."""
    matched = {p.digest for p, _ in data_hits}
    tables = {p.digest: e for p, e in entries if p.kind == "data" and e["library"] == lib}
    profiles = {e["profile"] for _, e in entries if e["kind"] == "func" and e["library"] == lib}
    stable = {d for d, e in tables.items() if set(e["profiles"]) == profiles}
    refs = defaultdict(lambda: defaultdict(list))     # name -> version -> [refs per profile]
    for p, e in entries:
        if p.kind == "func" and e["library"] == lib:
            for v in e["versions"]:
                refs[p.name][v].append(set(p.refs) & stable)
    out = set()
    for name, per_version in refs.items():
        proven = bool(versions)
        for v in versions:
            sets = per_version.get(v, [])
            certain = set.intersection(*sets) if len(sets) == len(profiles) else set()
            certain = {d for d in certain if v in tables[d]["versions"]}
            if not certain or certain & matched:
                proven = False
                break
        if proven:
            out.add(name)
    return out


def _walk(code: bytes, spans: list[tuple[int, int]], pats, align: int = 16,
          max_steps: int = 4096) -> list[tuple[int, int]]:
    """Explain the bytes after each matched function by walking forward: the
    linker lays an object's functions out back to back, each at the next
    alignment boundary, so the next function must start between the end of
    the previous one and that boundary. Only a pattern that matches exactly
    there extends the walk. Small patterns found this way explain bytes; they
    never count as a match."""
    by_head: dict[bytes, list] = defaultdict(list)
    wild = []
    for p in pats:
        if len(p.code) >= 2 and p.mask[0] and p.mask[1]:
            by_head[p.code[:2]].append(p)
        else:
            wild.append(p)
    for lst in by_head.values():
        lst.sort(key=lambda p: -len(p.code))
    out, seen = [], set()
    for _, end in sorted(spans):
        pos, steps = end, 0
        while steps < max_steps and pos not in seen:
            seen.add(pos)
            steps += 1
            nxt = None
            for q in range(pos, min(-(-pos // align) * align, len(code) - 1) + 1):
                for p in by_head.get(code[q:q + 2], ()) or ():
                    if p.matches_at(code, q):
                        nxt = (q, q + len(p.code)); break
                if nxt is None:
                    for p in wild:
                        if p.matches_at(code, q):
                            nxt = (q, q + len(p.code)); break
                if nxt:
                    break
            if nxt is None or nxt[1] <= pos:
                break
            out.append(nxt)
            pos = nxt[1]
    return out


def _occurs(code: bytes, p: Pattern) -> bool:
    a_off, anchor = p.anchor()
    if not anchor:
        return True          # nothing fixed to look for: cannot rule it out
    pos = code.find(anchor)
    while pos != -1:
        if p.matches_at(code, pos - a_off):
            return True
        pos = code.find(anchor, pos + 1)
    return False


def _gaps(code: bytes, spans: list[tuple[int, int]], min_gap: int = 32) -> list[int]:
    """Sizes of uncovered runs (padding bytes not counted) between the first
    and last matched piece."""
    if not spans:
        return []
    spans.sort()
    out, end = [], spans[0][1]
    for s, e in spans[1:]:
        if s > end:
            start = min(s, -(-end // 16) * 16)   # alignment filler (multi-byte NOPs) after a function
            n = sum(1 for b in code[start:s].replace(b"\x0f\x0b", b"") if b not in _PADDING)
            if n >= min_gap:
                out.append(n)
        end = max(end, e)
    return sorted(out, reverse=True)


def identify(path: str, entries) -> list[Identification]:
    return identify_bytes(open(path, "rb").read(), entries)


def identify_bytes(raw: bytes, entries) -> list[Identification]:
    func_hits, data_hits = matcher.scan(raw, entries)
    every_func_hit = func_hits
    code = matcher.executable_bytes(raw)
    # generic patterns (also found in unrelated libraries) identify nothing
    func_hits = [h for h in func_hits if not h[1].get("generic")]
    all_data_hits = data_hits
    data_hits = [h for h in data_hits if not h[1].get("generic")]
    by_lib_prof = defaultdict(list)
    for h in func_hits:
        by_lib_prof[(h[1]["library"], h[1]["profile"])].append(h)
    data_by_lib = defaultdict(list)
    for h in data_hits:
        data_by_lib[h[1]["library"]].append(h)

    found_banner = {lib: sorted({m.decode() for m in rx.findall(raw)}, key=key)
                    for lib, rx in banners().items()}

    def narrow(versions, extra):
        both = sorted(set(versions) & set(extra), key=key)
        return both or versions

    results = []
    for lib in sorted({l for l, _ in by_lib_prof} | set(data_by_lib)):
        banner = found_banner.get(lib, [])
        dhits = data_by_lib.get(lib, [])
        dvers, _, _ = _best_versions(dhits)
        profs = {p: h for (l, p), h in by_lib_prof.items() if l == lib
                 and max(pat.fixed for pat, *_ in h) >= MIN_BIG_FUNCTION}
        prof, phits = (max(profs.items(), key=lambda kv: len({p.name for p, *_ in kv[1]}))
                       if profs else (None, []))
        if len({p.name for p, *_ in phits}) >= MIN_FUNCTIONS:
            versions, best, n_names = _best_versions(phits)
            consistent = n_names - best <= max(1, int(MAX_CONTRADICTION * n_names))
            versions = narrow(narrow(versions, dvers), banner)
            known: dict[str, set[str]] = defaultdict(set)
            for p, e in entries:
                if e["library"] == lib and e["profile"] == prof:
                    for v in e["versions"]:
                        known[v].update(e.get("aliases") or [e["name"]])
            spans = [(off, off + len(p.code)) for p, e, off in every_func_hit
                     if e["library"] == lib and e["profile"] == prof]
            # The library's range is bounded by identified functions only:
            # cold fragments (.text.unlikely) are laid out ahead of the
            # program's own code and would pull main() into the range.
            body = [(off, off + len(p.code)) for p, e, off in every_func_hit
                    if e["library"] == lib and e["profile"] == prof and ".cold" not in p.name]
            bounds = (min(s_ for s_, _ in body), max(e_ for _, e_ in body)) if body else (0, 0)
            small = [(p, e) for p, e in entries if p.kind == "small"
                     and e["library"] == lib and e["profile"] == prof]
            spans += _walk(code, spans, [p for p, e in entries if p.kind in ("func", "small")
                                         and e["library"] == lib and e["profile"] == prof
                                         and set(e["versions"]) & set(versions)])
            small_known: dict[str, set[str]] = defaultdict(set)
            for p, e in small:
                for v in e["versions"]:
                    small_known[v].update(e.get("aliases") or [p.name])
            small_found = {n for p, e in small if _occurs(code, p)
                           for n in (e.get("aliases") or [p.name])}
            sizes: dict[str, int] = {}
            for p, e in entries:
                if p.kind == "func" and e["library"] == lib and e["profile"] == prof \
                        and set(e["versions"]) & set(versions):
                    for n in e.get("aliases") or [p.name]:
                        sizes[n] = min(sizes.get(n, 1 << 30), len(p.code))
            ordered = sorted({v for p, e in entries if e["library"] == lib for v in e["versions"]}, key=key)
            lo = ordered.index(versions[0]) if versions else 0
            hi = ordered.index(versions[-1]) if versions else 0
            neighbours = (ordered[lo - 1] if lo > 0 else None,
                          ordered[hi + 1] if hi + 1 < len(ordered) else None)
            compiled = {v: set(e["names"]) for _, e in entries
                        if e["kind"] == "symbols" and e["library"] == lib and e["profile"] == prof
                        for v in e["versions"]}
            results.append(Identification(
                library=lib, versions=versions, method="fingerprint", profile=prof,
                matched={n for p, e, _ in phits for n in (e.get("aliases") or [p.name])},
                consistent=consistent,
                known=dict(known), compiled=compiled, gaps=_gaps(code, [sp for sp in spans if bounds[0] <= sp[0] and sp[1] <= bounds[1]]),
                sizes=sizes, neighbours=neighbours,
                small_known=dict(small_known), small_found=small_found))
        elif (len({e["object"] for _, e, _ in dhits}) >= MIN_DATA_OBJECTS
              and len({(e["object"], e["code"]) for _, e, _ in dhits}) >= MIN_DATA_TABLES):
            # Unknown toolchain: the library and its version range are still
            # recognisable from its tables, but nothing can be said about which
            # functions are linked.
            versions = narrow(dvers, banner)
            results.append(Identification(
                library=lib, versions=versions, method="data",
                absent=absent_by_tables(entries, lib, versions,
                                        [(p, e) for p, e, _ in all_data_hits if e["library"] == lib])))

    seen = {r.library for r in results}
    for lib, vers in found_banner.items():
        if vers and lib not in seen:
            results.append(Identification(library=lib, versions=vers, method="string"))
    return results


def load_cves(library: str) -> dict:
    text = resources.files(__package__).joinpath(f"data/{library}_cves.json").read_text()
    return json.loads(text)


def verdicts(ident: Identification, cve_data: dict) -> list[Verdict]:
    out = []
    for c in cve_data["cves"]:
        hit = [in_ranges(v, c["ranges"]) for v in ident.versions]
        if ident.method == "fingerprint" and not ident.exact:
            # Unexplained code: the real version may lie between the DB
            # versions around the match. If the CVE range boundary falls in
            # there, the version cannot settle it.
            near = [n for n in ident.neighbours if n]
            if any(in_ranges(n, c["ranges"]) for n in near) and not all(hit):
                hit = hit + [True, False]
        if not any(hit):
            continue  # no candidate version is in the NVD range: nothing to report
        if c.get("outside_library"):
            out.append(Verdict(c["id"], "not_affected", "code_not_present",
                               f"vulnerable code lives in {c['outside_library']}"))
            continue
        # requires_all: every function must be linked; requires_any: one suffices
        groups = [[f] for f in c.get("requires_all", [])]
        if c.get("requires_any"):
            groups.append(list(c["requires_any"]))
        need = [f for g in groups for f in g]
        if ident.can_prove_absence:
            # Absence is decided per candidate version that is in the CVE's
            # range (the others are not affected whatever is linked). A
            # version the DB has not fingerprinted (neighbour expansion
            # above) can prove nothing.
            in_range = [v for v, h in zip(ident.versions, hit) if h]
            unseen_release = len(hit) > len(ident.versions) and hit[len(ident.versions)]

            def recognisable(f, v):
                # the DB would have recognised f in this version (big or small
                # pattern), nothing that looks like f's small pattern is
                # anywhere in the code, and no unexplained run is big enough
                if f in ident.small_found:
                    return False
                if f not in ident.known.get(v, ()) and f not in ident.small_known.get(v, ()):
                    return False
                size = ident.sizes.get(f)
                return size is None or not any(g >= GAP_FRACTION * size for g in ident.gaps)

            def unbuilt(f, v):
                # the matched build of this version does not define f at all
                # (e.g. TLS 1.3 compiled out); needs the whole range explained
                return ident.exact and bool(ident.compiled) and f not in ident.compiled.get(v, {f})

            def absent(g):
                if unseen_release or not in_range or any(f in ident.matched for f in g):
                    return None
                how = set()
                for v in in_range:
                    for f in g:
                        if unbuilt(f, v):
                            how.add("requires_configuration")
                        elif recognisable(f, v):
                            how.add("code_not_present")
                        else:
                            return None
                return "requires_configuration" if how == {"requires_configuration"} else "code_not_present"

            found = next(((g, r) for g in groups if (r := absent(g))), None)
            if found:
                g, reason = found
                detail = (f"not compiled in the matched {ident.profile} build: " if reason == "requires_configuration"
                          else "not linked: ") + ", ".join(g)
                out.append(Verdict(c["id"], "not_affected", reason, detail))
                continue
            if all(any(f in ident.matched for f in g) for g in groups):
                state = "affected" if all(hit) else "uncertain"
                linked = [f for f in need if f in ident.matched]
                out.append(Verdict(c["id"], state, "code_present",
                                   f"linked: {', '.join(linked)}"))
                continue
        gone = next((g for g in groups if all(f in ident.absent for f in g)), None)
        if gone:
            out.append(Verdict(c["id"], "not_affected", "code_not_present",
                               f"tables always referenced by {', '.join(gone)} are absent"))
            continue
        state = "affected_unverified" if all(hit) else "uncertain"
        out.append(Verdict(c["id"], state, "version_only",
                           "version is in range; code presence not verifiable"))
    return out
