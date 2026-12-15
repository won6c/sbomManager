"""External-binary pilot: scan (step 1) and score (step 2). Frozen before the scan.

  python score_pilot.py scan  <external_out> <corpus_out>   -> <external_out>/scan.jsonl
  python score_pilot.py score <external_out>                -> evaluations/binsbom/external/RESULTS.md

Scan: binsbom with the full DB built from the in-sample corpus (no Debian build in it), via the same
identify()+verdicts() entry point as evaluations/binsbom/evaluate.py, and the cve-bin-tool 3.4 baseline
(its version checkers + the same CVE ranges). Variants: stripped, and scrubbed where scrub.py validated it
AND binsbom's matched functions equal those of the stripped copy (otherwise the scrubbed observation is
dropped and counted).
"""
from __future__ import annotations

import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parents[2] / "src"))

FLAG = {"affected", "affected_unverified", "uncertain"}
POS_ABSENT = {"code_not_present", "requires_configuration"}


def db_versions():
    import re
    out = {}
    for p in (HERE.parent / "corpus/libs").glob("*/lib.sh"):
        m = re.search(r'^VERSIONS="([^"]+)"', p.read_text(), re.M)
        out[p.parent.name] = set(m.group(1).split())
    return out


def scan(O: Path, corpus: Path):
    import evaluate as ev
    from binsbom.identify import identify, verdicts
    cves = {lib: json.loads((HERE.parents[2] / f"src/binsbom/data/{lib}_cves.json").read_text()) for lib in ev.LIBRARIES}
    db = ev.build_db(corpus)
    scrub = json.loads((O / "scrub_results.json").read_text())
    with open(O / "scan.jsonl", "w") as out:
        for r in map(json.loads, open(O / "truth.jsonl")):
            stem = O / r["path"][:-len(".plain")]
            variants = ["stripped"] + (["scrubbed"] if scrub.get(r["path"], [1])[0] == 0 else [])
            for var in variants:
                p = f"{stem}.{var}"
                res = {}
                for i in identify(p, db):
                    res[i.library] = {"versions": i.versions, "method": i.method, "exact": bool(getattr(i, "exact", False)),
                                      "matched": sorted(getattr(i, "matched", []) or []),
                                      "verdicts": [[v.cve, v.state, v.reason] for v in verdicts(i, cves[i.library])]}
                base = ev._baseline(p, cves)
                out.write(json.dumps({"path": r["path"], "variant": var, "ours": res, "baseline": base}) + "\n")
                out.flush()
                print(r["path"], var, sorted(res), file=sys.stderr)


def score(O: Path):
    truth = {r["path"]: r for r in map(json.loads, open(O / "truth.jsonl"))}
    scans = [json.loads(l) for l in open(O / "scan.jsonl")]
    by = defaultdict(dict)
    for s in scans:
        by[s["path"]][s["variant"]] = s
    dropped = []
    for path, v in by.items():  # scrubbed must not change non-banner evidence
        if "scrubbed" in v:
            a = {k: x["matched"] for k, x in v["stripped"]["ours"].items()}
            b = {k: x["matched"] for k, x in v["scrubbed"]["ours"].items()}
            if a != b:
                dropped.append(path)
                del v["scrubbed"]
    dbv = db_versions()
    L = []
    w = L.append
    w("# External-binary pilot: Debian-built archives\n")
    w("Pre-registered plan: plan_pilot_v2.md + amendment 1 (Codex-reviewed). Truth, adjudications, version table and this")
    w("scorer were committed before the scan. binsbom DB = the in-sample corpus only (Alpine musl, gcc 13/clang 17 builds);")
    w("no Debian build was fingerprinted. Claim supported: *given our CVE metadata*, how binsbom's library / version /")
    w("function identification transfers to Debian-built archives for these callers.\n")
    w(f"Scrubbed observations dropped because matched functions changed vs stripped: {len(dropped)}\n")

    for var in ("stripped", "scrubbed"):
        w(f"\n## Variant: {var}\n")
        rows = [(truth[p], v[var]) for p, v in by.items() if var in v]
        # library identification
        w("### Library identification (target library, truth = linker map)\n")
        w("| build | library | binaries | binsbom detected | cve-bin-tool detected | binsbom other-library reports | missed embedded libraries |")
        w("|---|---|---|---|---|---|---|")
        agg = defaultdict(Counter)
        for t, s in rows:
            if t["library"].startswith("neg-") or t["library"] == "none":
                continue
            k = (t["build"], t["library"])
            agg[k]["n"] += 1
            agg[k]["ours"] += t["library"] in s["ours"]
            agg[k]["base"] += t["library"] in s["baseline"]
            agg[k]["other"] += sum(1 for l in s["ours"] if l not in t["libraries"])
            agg[k]["missed_emb"] += sum(1 for l in t["libraries"] if l != t["library"] and l not in s["ours"])
        tot = Counter()
        for k in sorted(agg):
            a = agg[k]
            tot.update(a)
            w(f"| {k[0]} | {k[1]} | {a['n']} | {a['ours']} | {a['base']} | {a['other']} | {a['missed_emb']} |")
        w(f"| all | all | {tot['n']} | {tot['ours']} | {tot['base']} | {tot['other']} | {tot['missed_emb']} |")
        # version
        w("\n### Version (binsbom; target library detected)\n")
        w("| version in DB? | detections | set contains truth | singleton exact | wrong non-empty set | mean set size |")
        w("|---|---|---|---|---|---|")
        vv = defaultdict(Counter)
        for t, s in rows:
            got = s["ours"].get(t["library"])
            if not got or "version" not in t:
                continue
            key = "in DB" if t["version"] in dbv.get(t["library"], ()) else "not in DB"
            c = vv[key]
            c["n"] += 1
            c["contains"] += t["version"] in got["versions"]
            c["exact"] += got["versions"] == [t["version"]]
            c["wrong"] += bool(got["versions"]) and t["version"] not in got["versions"]
            c["size"] += len(got["versions"])
        for k in ("in DB", "not in DB"):
            c = vv[k]
            if c["n"]:
                w(f"| {k} | {c['n']} | {c['contains']} | {c['exact']} | {c['wrong']} | {c['size'] / c['n']:.1f} |")
        # CVE alerts
        w("\n### CVE alert score (flag = affected / affected_unverified / uncertain)\n")
        w("Unknown truth is excluded; its count is shown. 'Fixed' = Debian backport verified in the applied source.\n")
        w("| build | tool | Affected flagged (TP) | Affected missed (FN) | flagged on Fixed (backport FP) | flagged on Not Present | flagged on Not Affected | Unknown excluded |")
        w("|---|---|---|---|---|---|---|---|")
        for build in ("bullseye-release", "bullseye", "trixie"):
            for tool in ("ours", "baseline"):
                c = Counter()
                for t, s in rows:
                    if t["build"] != build or "labels" not in t:
                        continue
                    got = s[tool].get(t["library"]) or {}
                    if tool == "ours":
                        flagged = {cv for cv, st, _ in got.get("verdicts", []) if st in FLAG}
                    else:
                        flagged = set(got.get("flagged", []))
                    for cid, lab in t["labels"].items():
                        f = cid in flagged
                        if lab == "Affected":
                            c["tp" if f else "fn"] += 1
                        elif lab == "Fixed":
                            c["bfp"] += f
                        elif lab == "Not Present":
                            c["np"] += f
                        elif lab.startswith("Not Affected"):
                            c["na"] += f
                        else:
                            c["unk"] += 1
                name = "binsbom" if tool == "ours" else "cve-bin-tool 3.4 checkers + same ranges"
                w(f"| {build} | {name} | {c['tp']} | {c['fn']} | {c['bfp']} | {c['np']} | {c['na']} | {c['unk']} |")
        # function evidence
        w("\n### Function-evidence score (binsbom verdict reason vs fix-function truth)\n")
        w("code_present = says linked; code_not_present / requires_configuration = says absent; version_only or no")
        w("verdict = abstains. Scored on every label, Fixed included.\n")
        w("| truth formula | says linked | says absent | abstains |")
        w("|---|---|---|---|")
        fe = defaultdict(Counter)
        for t, s in rows:
            if "labels" not in t:
                continue
            got = s["ours"].get(t["library"]) or {}
            reason = {cv: rs for cv, _, rs in got.get("verdicts", [])}
            for cid, lab in t["labels"].items():
                tf = "absent" if lab == "Not Present" else "unknown" if lab.startswith("Unknown (inlined") else "present"
                rs = reason.get(cid)
                said = "linked" if rs == "code_present" else "absent" if rs in POS_ABSENT else "abstain"
                fe[tf][said] += 1
        for tf in ("present", "absent", "unknown"):
            if fe[tf]:
                w(f"| {tf} | {fe[tf]['linked']} | {fe[tf]['absent']} | {fe[tf]['abstain']} |")
        # negatives
        w("\n### Negatives (no target library; hard negatives = similar libraries not in the DB)\n")
        w("| binary | libraries truly present (map) | binsbom reported | cve-bin-tool reported |")
        w("|---|---|---|---|")
        for t, s in rows:
            if t["library"].startswith("neg-") or t["library"] == "none":
                w(f"| {t['build']}/{t['caller']} | {', '.join(t['libraries']) or '-'} | {', '.join(sorted(s['ours'])) or '-'} | {', '.join(sorted(s['baseline'])) or '-'} |")
        # backport pairs
        if var == "stripped":
            w("\n### Backport pairs (same upstream version and caller; release-day Affected vs final verified Fixed)\n")
            w("| library | caller | CVE | release-day flagged | final flagged | binsbom reason release-day / final |")
            w("|---|---|---|---|---|---|")
            idx = {(t["build"], t["library"], t["caller"]): (t, s) for t, s in rows}
            for (b, lib, caller), (t, s) in sorted(idx.items()):
                if b != "bullseye-release" or (("bullseye", lib, caller) not in idx):
                    continue
                t2, s2 = idx[("bullseye", lib, caller)]
                for cid, lab in t["labels"].items():
                    if lab == "Affected" and t2["labels"].get(cid) == "Fixed":
                        def st(sx):
                            v = {cv: (stt, rs) for cv, stt, rs in (sx["ours"].get(lib) or {}).get("verdicts", [])}
                            return v.get(cid, ("-", "no verdict"))
                        a, b2 = st(s), st(s2)
                        w(f"| {lib} | {caller} | {cid} | {a[0] in FLAG} | {b2[0] in FLAG} | {a[1]} / {b2[1]} |")
    # clustered bootstrap for the headline: alert recall on Affected (stripped), cluster = (build, library)
    w("\n## Uncertainty\n")
    rows = [(truth[p], v["stripped"]) for p, v in by.items()]
    clusters = defaultdict(list)
    for t, s in rows:
        if "labels" not in t:
            continue
        flagged = {cv for cv, st, _ in (s["ours"].get(t["library"]) or {}).get("verdicts", []) if st in FLAG}
        for cid, lab in t["labels"].items():
            if lab == "Affected":
                clusters[(t["build"], t["library"])].append(cid in flagged)
    keys = list(clusters)
    if keys:
        rng = random.Random(0)
        est = []
        for _ in range(2000):
            pick = [x for k in (rng.choice(keys) for _ in keys) for x in clusters[k]]
            est.append(sum(pick) / len(pick))
        est.sort()
        allv = [x for k in keys for x in clusters[k]]
        w(f"binsbom alert recall on Affected (stripped): {sum(allv)}/{len(allv)} = {sum(allv)/len(allv):.2f}, "
          f"95% bootstrap CI clustered by (build, library), {len(keys)} clusters: [{est[50]:.2f}, {est[1949]:.2f}]. "
          "Challenge-set sensitivity (release-day builds chosen to contain unfixed CVEs), not population recall.")
    (HERE / "RESULTS.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    if sys.argv[1] == "scan":
        scan(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        score(Path(sys.argv[2]))
