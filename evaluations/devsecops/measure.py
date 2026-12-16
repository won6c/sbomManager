"""DevSecOps measurements (PREREG.md): run and score. Frozen with PREREG before any measured run.

  python measure.py run-a   <out_dir>   tools on the external corpus (manifest_a.json) -> <out_dir>/a/
  python measure.py run-b   <out_dir>   build every pair, SBOMs, drift, cyclonedx-cli diff -> <out_dir>/b/
  python measure.py score   <out_dir>   -> RESULTS.md next to this file

Scoring functions are pure (dicts in, dicts out) and unit-tested in test_measure.py on synthetic data.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "src"))

REVIEW = {"static-linked", "version-mismatch", "artifact-only", "source-only", "unresolved"}


def load(p):
    return json.loads(Path(p).read_text())


# ------------------------------------------------------------------ A: mapping and scoring (pure)

def norm_version(v: str | None) -> str | None:
    if not v:
        return None
    v = v.strip()
    v = v[1:] if v[:1] in "vV" and v[1:2].isdigit() else v
    v = re.sub(r"^\d+:", "", v)
    return re.split(r"[-+~]", v, maxsplit=1)[0] or None


def components(sbom: dict):
    stack = list(sbom.get("components", []))
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))
        yield c


def map_libraries(sbom: dict | None, aliases: dict) -> dict:
    """{db library name: set of normalised versions (empty set = reported without version)}"""
    if not sbom:
        return {}
    rev = {a.lower(): lib for lib, al in aliases.items() for a in al}
    out: dict = {}
    for c in components(sbom):
        if c.get("type") in ("file", "operating-system"):
            continue
        lib = rev.get((c.get("name") or "").lower())
        if lib:
            out.setdefault(lib, set())
            v = norm_version(c.get("version"))
            if v:
                out[lib].add(v)
    return out


def score_a(rows: list[dict], reported: dict, truth_version: dict, libs: list[str]) -> dict:
    """rows: manifest rows; reported[tool][path] = map_libraries(...) or None (tool failed);
    truth_version[path] = truth upstream version of the target library."""
    res = {}
    for tool, per in reported.items():
        tp = fp = fn = tn = 0
        rec_n = rec_d = 0
        ver = Counter()
        failed = []
        bins_with_fp = 0
        for r in rows:
            got = per.get(r["path"])
            if got is None:
                failed.append(r["path"])
                got = {}
            truth = set(r["libraries_in_map"]) & set(libs)
            fps = 0
            for lib in libs:
                if lib in got and lib in truth:
                    tp += 1
                elif lib in got:
                    fp += 1
                    fps += 1
                elif lib in truth:
                    fn += 1
                else:
                    tn += 1
            bins_with_fp += fps > 0
            if r["target_row"]:
                rec_d += 1
                if r["library"] in got:
                    rec_n += 1
                    vs = got[r["library"]]
                    tv = norm_version(truth_version.get(r["path"]))
                    if not vs:
                        ver["no version"] += 1
                    elif vs == {tv}:
                        ver["exact"] += 1
                    elif tv in vs:
                        ver["set contains truth"] += 1
                    else:
                        ver["wrong"] += 1
                else:
                    ver["not detected"] += 1
        res[tool] = {"recall": (rec_n, rec_d), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                     "precision": (tp, tp + fp), "false_report_rate": (fp, fp + tn),
                     "binaries_with_false_report": (bins_with_fp, len(rows)),
                     "version": dict(ver), "failed": failed}
    return res


def score_cves(rows: list[dict], grype_by_tool: dict, labels: dict) -> dict:
    """grype_by_tool[tool][path] = set of IDs, or None when the scan failed (counted, never treated as empty)."""
    """Operational CVE output: (binary, CVE) pairs for the target library, deduplicated per binary,
    split by truth label. Unknown-truth pairs are counted separately and never in a rate."""
    out = {}
    for tool, per in grype_by_tool.items():
        c = Counter()
        for r in rows:
            if not r["target_row"]:
                continue
            found = per.get(r["path"])
            if found is None:
                c["failed scans"] += 1
                continue
            lab_ids = set(labels.get(r["path"], {}))
            c["no truth label reported"] += len(found - lab_ids)      # yield the pilot has no label for
            for cve, lab in labels.get(r["path"], {}).items():
                key = ("Affected" if lab == "Affected" else "Fixed" if lab == "Fixed" else
                       "Not Present" if lab == "Not Present" else
                       "Not Affected" if lab.startswith("Not Affected") else "Unknown")
                c[key + " total"] += 1
                c[key + " reported"] += cve in found
        out[tool] = dict(c)
    return out


def grype_cves_for(grype: dict | None, library: str, aliases: dict) -> set:
    if not grype:
        return set()
    names = {a.lower() for a in aliases[library]}
    found = set()
    for m in grype.get("matches", []):
        if (m["artifact"].get("name") or "").lower() in names:
            found.add(m["vulnerability"]["id"])
            for rel in m.get("relatedVulnerabilities", []):
                found.add(rel.get("id"))
    return found


# ------------------------------------------------------------------ B: scoring (pure)

def _loc_ok(entry: dict, want: str | None) -> bool:
    return not want or any((l or "").rstrip("/").endswith(want) for l in entry.get("locations", []))


def score_b_pair(drift: dict, labels: dict, baseline_diff: dict | None, syft_only_diff: dict | None) -> dict:
    entries = drift.get("entries", [])
    used = set()
    items = []
    for lab in labels.get("constructed", []):
        hit = None
        for i, e in enumerate(entries):
            same = (e.get("identity") == lab["identity"] if lab["identity"] is not None
                    else e.get("identity") is None and e.get("name") == lab.get("name")
                    and (not lab.get("side") or e.get("side") == lab["side"]))
            if same and _loc_ok(e, lab.get("location_endswith")):
                hit = i
                break
        got = entries[hit]["class"] if hit is not None else None
        if hit is not None:
            used.add(hit)
            e = entries[hit]
            # versions and counts are part of the label when given
            if "artifact_version" in lab and e.get("versions") != [lab["artifact_version"]]:
                got = f"{got} (artifact versions {e.get('versions')})"
            if "source_version" in lab:
                sv = e.get("source_versions") if lab["class"] == "version-mismatch" else e.get("versions")
                if sv != [lab["source_version"]]:
                    got = f"{got} (source versions {sv})"
            if "count" in lab and e.get("count", 1) != lab["count"]:
                got = f"{got} (count {e.get('count', 1)})"
        surfaced = {name: _surfaced(d, lab["identity"] or lab.get("name")) for name, d in
                    (("cyclonedx_diff_augmented", baseline_diff), ("cyclonedx_diff_syft_only", syft_only_diff))}
        items.append({"identity": lab["identity"] or lab.get("name"), "label": lab["class"], "drift": got, "ok": got == lab["class"],
                      "uncertain_before_run": lab.get("uncertain_before_run", False), **surfaced})
    unlabelled = [e for i, e in enumerate(entries)
                  if i not in used and e.get("class") in REVIEW and not _rule_covers(e, labels.get("rules", []), labels)]
    violations = [m for m in labels.get("must_not", [])
                  if any(e.get("class") == m["class"] and (not m.get("identity") or e.get("identity") == m["identity"])
                         for e in entries)]
    return {"items": items, "unlabelled_review": [{"class": e["class"], "identity": e.get("identity") or e.get("name")}
                                                  for e in unlabelled],
            "must_not_violations": violations}


def _purl_type(identity: str | None) -> str | None:
    return identity.split(":", 1)[1].split("/", 1)[0] if identity and identity.startswith("pkg:") else None


def _rule_covers(e: dict, rules: list, labels: dict) -> bool:
    """Bulk rules (secondary). A rule covers an entry only if the class also agrees."""
    for r in rules:
        p = r["predicate"]
        if p == "purl_type in [deb]":
            ok = _purl_type(e.get("identity")) == "deb"
        elif p == "identity in policy.artifact_only_expected":
            ok = e.get("identity") in labels.get("policy", {}).get("artifact_only_expected", [])
        elif p.startswith("identity == "):
            ok = e.get("identity") == p.split("== ", 1)[1]
        elif p == "no purl":
            ok = e.get("identity") is None
        else:
            raise ValueError(f"unknown predicate {p}")
        if ok and e.get("class") == r["class"]:
            return True
    return False


def _surfaced(diff: dict | None, identity: str) -> bool | None:
    """cyclonedx-cli diff --component-versions groups by component name. A labelled item is surfaced
    when the group of its name has a non-empty added or removed list."""
    if diff is None:
        return None
    if identity is None:
        return None
    name = identity.rsplit("/", 1)[-1]
    g = diff.get("componentVersions", {}).get(name)
    return bool(g and (g.get("added") or g.get("removed")))


# ------------------------------------------------------------------ runners (I/O)

def _img(tool):
    return load(REPO / "ci/tools.lock.json")[tool]["image"]


def _docker(args, **kw):
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
                        "--tmpfs", "/tmp:rw,exec,mode=1777", "-e", "HOME=/tmp", *args], capture_output=True, text=True, **kw)
    if r.returncode == 125:   # docker daemon error: the single documented retry
        r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
                            "--tmpfs", "/tmp:rw,exec,mode=1777", "-e", "HOME=/tmp", *args], capture_output=True, text=True, **kw)
    return r


def _failed(d: Path, outputs: list[str], r) -> bool:
    """A non-zero exit removes the tool's outputs, so a partial file is never scored as a result."""
    if r.returncode == 0:
        return False
    for o in outputs:
        (d / o).unlink(missing_ok=True)
    (d / (outputs[0] + ".err")).write_text((r.stderr or "") if isinstance(r.stderr, str) else "")
    return True


def run_a(out: Path, corpus: Path, db: Path):
    m = load(HERE / "manifest_a.json")
    nm = load(HERE / "name_map.json")
    A = out / "a"
    A.mkdir(parents=True, exist_ok=True)
    for r in m["rows"]:
        src = corpus / r["path"]
        if hashlib.sha256(src.read_bytes()).hexdigest() != r["sha256"]:
            sys.exit(f"refusing: {r['path']} does not match manifest_a.json")
    log = open(A / "run.log", "a")
    for r in m["rows"]:
        d = A / r["path"].replace("/", "__")
        inp = d / "in"
        if inp.exists():
            shutil.rmtree(inp)
        inp.mkdir(parents=True)
        caller = Path(r["path"]).name.rsplit(".", 1)[0]
        shutil.copy2(corpus / r["path"], inp / caller)
        mounts = ["-v", f"{inp}:/in:ro", "-v", f"{d}:/out"]
        s = _docker(["-e", "SYFT_CHECK_FOR_APP_UPDATE=false", *mounts, _img("syft"), *nm["tools"]["syft"]["argv"]])
        t = _docker([*mounts, _img("trivy"), *nm["tools"]["trivy"]["argv"]])
        p = subprocess.run([sys.executable, "-m", "devsecops.presence", str(inp), "--db", str(db), "-o", str(d / "presence.json")],
                           capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(REPO / "src")})
        _failed(d, ["syft.cdx.json"], s)
        _failed(d, ["trivy.cdx.json"], t)
        _failed(d, ["presence.json"], p)
        if s.returncode == 0 and p.returncode == 0:
            mg = subprocess.run([sys.executable, "-m", "devsecops.merge", str(d / "syft.cdx.json"), str(d / "presence.json"),
                                 "--out", str(d / "pipeline.cdx.json"), "--grype-out", str(d / "pipeline.grype.cdx.json")],
                                capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(REPO / "src")})
            _failed(d, ["pipeline.cdx.json", "pipeline.grype.cdx.json"], mg)
        print(r["path"], "syft", s.returncode, "trivy", t.returncode, "presence", p.returncode, file=log, flush=True)
        shutil.rmtree(inp)


def run_grype(out: Path):
    """One recorded Grype DB for every scan: tool SBOMs + truth-version counterfactual."""
    A = out / "a"
    nm = load(HERE / "name_map.json")
    truth = {json.loads(l)["path"]: json.loads(l) for l in open(REPO / "evaluations/binsbom/external/truth.jsonl")}
    vol = ["-v", "grype-db-measure:/db", "-e", "GRYPE_DB_CACHE_DIR=/db"]
    st = grype_db_status()
    if st != load(HERE / "FREEZE.json")["grype_db"]:
        sys.exit(f"refusing: Grype DB in volume grype-db-measure is {st}, frozen {load(HERE / 'FREEZE.json')['grype_db']}")
    (A / "grype-db-status.json").write_text(json.dumps(st))
    env = ["-e", "GRYPE_DB_AUTO_UPDATE=false", "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false"]
    for d in sorted(p for p in A.iterdir() if p.is_dir()):
        path = d.name.replace("__", "/")
        t = truth.get(path[:-len(".stripped")] + ".plain")
        if t and t["library"] in nm["counterfactual_cpe"] and t.get("version"):
            cf = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [{
                "type": "library", "name": t["library"], "version": t["version"], "bom-ref": "cf",
                "purl": f"pkg:generic/{t['library']}@{t['version']}",
                "cpe": nm["counterfactual_cpe"][t["library"]].format(v=t["version"])}]}
            (d / "counterfactual.cdx.json").write_text(json.dumps(cf))
        for name in ("syft.cdx.json", "trivy.cdx.json", "pipeline.grype.cdx.json", "counterfactual.cdx.json"):
            if (d / name).exists():
                g = subprocess.run(["docker", "run", "--rm", "--network", "none", *vol, *env, "-v", f"{d}:/w", _img("grype"),
                                    f"sbom:/w/{name}", "-o", "json", "--file", f"/w/{name}.grype.json"],
                                   capture_output=True, text=True, check=False)
                if g.returncode:
                    (d / f"{name}.grype.json").unlink(missing_ok=True)      # scored as a failed scan, never as empty
                    (d / f"{name}.grype.err").write_text(g.stderr)


def grype_db_status() -> dict:
    import urllib.parse as up
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", "grype-db-measure:/db", "-e", "GRYPE_DB_CACHE_DIR=/db",
                        _img("grype"), "db", "status", "-o", "json"], capture_output=True, text=True)
    d = json.loads(r.stdout or "{}")
    q = up.parse_qs(up.urlparse(d.get("from", "")).query)
    return {"built": d.get("built"), "schemaVersion": d.get("schemaVersion"), "archive_checksum": q.get("checksum", [None])[0]}


def run_b(out: Path, db: Path):
    B = out / "b"
    B.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
    for pair in sorted((HERE / "pairs").iterdir()):
        d = B / pair.name
        d.mkdir(exist_ok=True)
        tag = f"devsecops-pair-{pair.name}:measure"
        u = ["-v", f"{pair}:/in:ro", "-v", f"{d}:/out"]
        if _failed(d, ["source.cdx.json"], _docker(["-e", "SYFT_CHECK_FOR_APP_UPDATE=false", *u, _img("syft"), "dir:/in", "-o",
                                                       "cyclonedx-json=/out/source.cdx.json"])):
            continue
        b = subprocess.run(["docker", "build", "--progress=plain", "--no-cache", "-t", tag, str(pair)], capture_output=True, text=True)
        (d / "build.log").write_text(b.stdout + b.stderr)
        if b.returncode:
            continue
        subprocess.run(["docker", "save", tag, "-o", str(d / "image.tar")], check=True)
        sy = _docker(["-e", "SYFT_CHECK_FOR_APP_UPDATE=false", "-v", f"{d}:/out", _img("syft"), "docker-archive:/out/image.tar",
                      "-o", "cyclonedx-json=/out/syft.cdx.json"])
        cid = subprocess.run(["docker", "create", tag], capture_output=True, text=True, check=True).stdout.strip()
        subprocess.run(["docker", "export", cid, "-o", str(d / "rootfs.tar")], check=True)
        subprocess.run(["docker", "rm", cid], capture_output=True)
        pr = subprocess.run([sys.executable, "-m", "devsecops.presence", f"tar:{d / 'rootfs.tar'}", "--db", str(db),
                             "-o", str(d / "presence.json")], env=env, capture_output=True, text=True)
        for f in ("image.tar", "rootfs.tar"):
            (d / f).unlink(missing_ok=True)
        if _failed(d, ["syft.cdx.json"], sy) | _failed(d, ["presence.json"], pr):
            continue
        mg = subprocess.run([sys.executable, "-m", "devsecops.merge", str(d / "syft.cdx.json"), str(d / "presence.json"),
                             "--out", str(d / "artifact.cdx.json"), "--grype-out", str(d / "artifact.grype.cdx.json")],
                            env=env, capture_output=True, text=True)
        if _failed(d, ["artifact.cdx.json", "artifact.grype.cdx.json"], mg):
            continue
        dr = subprocess.run([sys.executable, "-m", "devsecops.drift", str(d / "source.cdx.json"), str(d / "artifact.cdx.json"),
                             "--policy", str(pair / "policy.json"), "--out", str(d / "drift.json"), "--markdown", str(d / "drift.md")],
                            env=env, capture_output=True, text=True)
        if _failed(d, ["drift.json", "drift.md"], dr):
            continue
        for a, b2, name in (("source.cdx.json", "artifact.cdx.json", "diff_augmented.json"),
                            ("source.cdx.json", "syft.cdx.json", "diff_syft_only.json")):
            r = _docker(["-v", f"{d}:/w", _img("cyclonedx-cli"), "diff", f"/w/{a}", f"/w/{b2}", "--component-versions",
                         "--output-format", "json"])
            (d / name).write_text(r.stdout if r.returncode == 0 else "")     # empty file = diff failed (scored as None)


FROZEN = ["PREREG.md", "manifest_a.json", "name_map.json", "syft-catalogers.json", "measure.py"]   # + code, tests, pairs


def frozen_hashes() -> dict:
    files = FROZEN + sorted(str(p.relative_to(HERE)) for p in (HERE / "pairs").rglob("*") if p.is_file())
    h = {f: hashlib.sha256((HERE / f).read_bytes()).hexdigest() for f in files}
    code = [p for d in ("src/devsecops", "src/binsbom") for p in (REPO / d).rglob("*")
            if p.is_file() and "__pycache__" not in p.parts]
    code += [REPO / "evaluations/benchmarks/test_measure.py",
             REPO / "evaluations/binsbom/external/truth.jsonl", REPO / "evaluations/binsbom/external/scan.jsonl"]
    for p in sorted(code):
        h["../../" + str(p.relative_to(REPO))] = hashlib.sha256(p.read_bytes()).hexdigest()
    h["../../ci/tools.lock.json"] = hashlib.sha256((REPO / "ci/tools.lock.json").read_bytes()).hexdigest()
    h["../../ci/presence-db.sha256"] = hashlib.sha256((REPO / "ci/presence-db.sha256").read_bytes()).hexdigest()
    return h


def check_freeze():
    f = load(HERE / "FREEZE.json")
    now = frozen_hashes()
    bad = sorted(k for k in set(f["files"]) | set(now) if f["files"].get(k) != now.get(k))
    if bad:
        sys.exit(f"refusing to run: changed since FREEZE.json: {bad}")


# ------------------------------------------------------------------ report

def _r(n, d):
    return f"{n}/{d}" + (f" = {n / d:.2f}" if d else "")


def score(out: Path) -> str:
    m = load(HERE / "manifest_a.json")
    nm = load(HERE / "name_map.json")
    libs = m["db_library_names"]
    truth = {json.loads(l)["path"]: json.loads(l) for l in open(REPO / "evaluations/binsbom/external/truth.jsonl")}
    tv = {r["path"]: truth[r["path"][:-len(".stripped")] + ".plain"].get("version") for r in m["rows"]}
    labels = {r["path"]: truth[r["path"][:-len(".stripped")] + ".plain"].get("labels", {}) for r in m["rows"]}
    pilot = {}
    for l in open(REPO / "evaluations/binsbom/external/scan.jsonl"):
        s = json.loads(l)
        if s["variant"] == "stripped":
            pilot[s["path"][:-len(".plain")] + ".stripped"] = s
    A = out / "a"
    reported: dict = defaultdict(dict)
    grype: dict = defaultdict(dict)
    for r in m["rows"]:
        d = A / r["path"].replace("/", "__")
        for tool, sb, gin in (("Syft", "syft.cdx.json", "syft.cdx.json"), ("Trivy", "trivy.cdx.json", "trivy.cdx.json"),
                              ("pipeline (Syft + presence)", "pipeline.cdx.json", "pipeline.grype.cdx.json")):
            try:
                reported[tool][r["path"]] = map_libraries(load(d / sb), nm["aliases"])
            except (OSError, ValueError):
                reported[tool][r["path"]] = None
            try:
                g = load(d / (gin + ".grype.json"))
                grype[tool][r["path"]] = grype_cves_for(g, r["library"], nm["aliases"]) if r["target_row"] else set()
            except (OSError, ValueError):
                grype[tool][r["path"]] = None
        try:
            g = load(d / "counterfactual.cdx.json.grype.json")
            grype["truth-version counterfactual (not scanner output)"][r["path"]] = grype_cves_for(g, r["library"], nm["aliases"])
        except (OSError, ValueError):
            grype["truth-version counterfactual (not scanner output)"][r["path"]] = None
        b = pilot.get(r["path"], {}).get("baseline", {})
        reported["cve-bin-tool 3.4 (pilot, reused)"][r["path"]] = {lib: {norm_version(v) for v in x.get("versions", [])}
                                                                    for lib, x in b.items()}
    sa = score_a(m["rows"], reported, tv, libs)
    sc = score_cves(m["rows"], grype, labels)
    L = ["# DevSecOps measurements", "", "Pre-registered in PREREG.md; inputs frozen in manifest_a.json, name_map.json, pairs/.", ""]
    L += ["## A. Hidden components (post-hoc benchmark on the pilot corpus, stripped binaries)", "",
          f"Units: {m['units']['binaries']} binaries, {m['units']['target_rows']} target rows, "
          f"{m['units']['positive_decisions']} positive and {m['units']['negative_decisions']} negative library decisions.", "",
          "| tool | target library recall | precision | false reports | binaries with a false report | failed runs |",
          "|---|---|---|---|---|---|"]
    for tool, x in sa.items():
        L.append(f"| {tool} | {_r(*x['recall'])} | {_r(*x['precision'])} | {_r(*x['false_report_rate'])} | "
                 f"{_r(*x['binaries_with_false_report'])} | {len(x['failed'])} |")
    L += ["", "Version of the target library: " + "; ".join(f"{t}: {dict(x['version'])}" for t, x in sa.items()), "",
          "### CVE output (Grype on each SBOM, one recorded DB; target library only; (binary, CVE) pairs)", "",
          "| tool | Affected | Fixed (backport) | Not Present | Not Affected | Unknown truth (excluded) | IDs with no pilot label | failed scans |", "|---|---|---|---|---|---|---|---|"]
    for tool, c in sc.items():
        def cell(k, c=c):
            return f"{c.get(k + ' reported', 0)}/{c.get(k + ' total', 0)}"
        L.append(f"| {tool} | {cell('Affected')} | {cell('Fixed')} | {cell('Not Present')} | {cell('Not Affected')} | {cell('Unknown')} | {c.get('no truth label reported', 0)} | {c.get('failed scans', 0)} |")
    L += ["", "## B. Drift classifier on constructed pairs (conformance, not accuracy)", "",
          "| pair | labelled item | label | drift.py | cyclonedx diff, augmented SBOM | cyclonedx diff, Syft only |", "|---|---|---|---|---|---|"]
    ok = tot = 0
    extra = []
    for pair in sorted((HERE / "pairs").iterdir()):
        d = out / "b" / pair.name
        try:
            drift = load(d / "drift.json")
        except (OSError, ValueError):
            lj = load(pair / "labels.json")
            extra.append((pair.name, [], [{"pair failed": "must_not checks could not be evaluated"}]))
            if not lj["constructed"]:
                L.append(f"| {pair.name} | (control, no labelled item) | – | pair failed (build or scan) | – | – |")
            for lab in lj["constructed"]:      # every labelled item counts as a miss
                tot += 1
                L.append(f"| {pair.name} | {lab['identity'] or lab.get('name')} | {lab['class']} | pair failed (build or scan) | – | – |")
            continue
        def maybe(p):
            try:
                return json.loads(p.read_text()) if p.exists() and p.read_text().strip() else None
            except ValueError:
                return None
        res = score_b_pair(drift, load(pair / "labels.json"), maybe(d / "diff_augmented.json"), maybe(d / "diff_syft_only.json"))
        for it in res["items"]:
            tot += 1
            ok += it["ok"]
            L.append(f"| {pair.name} | {it['identity']}{' (uncertain before run)' if it['uncertain_before_run'] else ''} | "
                     f"{it['label']} | {it['drift'] or 'not reported'} | {it['cyclonedx_diff_augmented']} | {it['cyclonedx_diff_syft_only']} |")
        extra.append((pair.name, res["unlabelled_review"], res["must_not_violations"]))
    L += ["", f"Labelled items classified as labelled: {ok}/{tot}", "", "Unlabelled review items (counted as false review items):", ""]
    for name, un, viol in extra:
        L.append(f"- {name}: {len(un)} " + (str(un[:8]) if un else "") + (f"; must-not violations: {viol}" if viol else ""))
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    cmd, out = sys.argv[1], Path(sys.argv[2])
    corpus = Path(os.environ.get("CORPUS", Path.home() / "work/external_out"))
    db = Path(os.environ.get("PRESENCE_DB", Path.home() / "work/corpus_out/db_presence.json.gz"))
    if cmd == "freeze":
        json.dump({"frozen_at_commit": subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                                                     text=True).stdout.strip(), "files": frozen_hashes(),
                   "grype_db": grype_db_status()},
                  open(HERE / "FREEZE.json", "w"), indent=1)
        sys.exit(0)
    if cmd in ("run-a", "run-b", "score"):
        check_freeze()
    if cmd in ("run-a", "run-b"):
        sub = out / ("a" if cmd == "run-a" else "b")
        if sub.exists() and any(sub.iterdir()):
            sys.exit(f"refusing: {sub} already has output; there is one measured run (PREREG.md)")
        if hashlib.sha256(db.read_bytes()).hexdigest() != (REPO / "ci/presence-db.sha256").read_text().split()[0]:
            sys.exit("refusing to run: presence DB does not match ci/presence-db.sha256")
    if cmd == "run-a":
        if grype_db_status() != load(HERE / "FREEZE.json")["grype_db"]:
            sys.exit("refusing: Grype DB in volume grype-db-measure differs from FREEZE.json")
        run_a(out, corpus, db)
        run_grype(out)
    elif cmd == "run-b":
        run_b(out, db)
    elif cmd == "score":
        (HERE / "RESULTS.md").write_text(score(out))
        print((HERE / "RESULTS.md").read_text())
