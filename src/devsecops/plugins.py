"""Analyzer plugins.

A plugin is one entry in a trusted JSON config:

  {"name": "gitleaks", "input": "source", "run_on": ["pr"], "budget_min": 5,
   "image": "ghcr.io/gitleaks/gitleaks@sha256:...",
   "argv": ["detect", "--source", "/in", "--report-format", "sarif", "--report-path", "/out/gitleaks.sarif"],
   "outputs": {"sarif": "gitleaks.sarif"}}

The runner mounts the input read-only at /in and an empty directory at /out,
runs the pinned image with a time budget, and writes status.json:

  ok | failed | timeout | skipped   + tool image, input digest, exit code, outputs

`failed` and `timeout` mean "not analysed", which is not the same as "nothing
found": aggregation reports them as gaps. An output that does not pass the
format check also turns the plugin into `failed`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from functools import lru_cache
from pathlib import Path

from .jsonio import read_json
from .net import FetchError, get_bytes

INPUTS = {"source", "image", "apk", "firmware", "iac"}
EVENTS = {"pr", "nightly", "manual"}
NETWORKS = {"none", "bridge"}            # never "host" or another container's network
MAX_RULES_BYTES = 32 << 20


# ---------------------------------------------------------------- output checks
# Full JSON-schema validation against the official schemas vendored in ci/schemas
# (SARIF 2.1.0 from OASIS, CycloneDX 1.6 from OWASP), plus the fields aggregation needs.

SCHEMAS = Path(__file__).resolve().parents[2] / "ci" / "schemas"


@lru_cache(maxsize=None)
def _validator(kind: str):
    import jsonschema
    from referencing import Registry, Resource
    if kind == "sarif":
        schema = json.loads((SCHEMAS / "sarif-schema-2.1.0.json").read_text())
        return jsonschema.Draft4Validator(schema)
    docs = {n: json.loads((SCHEMAS / n).read_text())
            for n in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")}
    reg = Registry().with_resources(
        [(n, Resource.from_contents(d)) for n, d in docs.items()]
        + [(d["$id"], Resource.from_contents(d)) for d in docs.values() if "$id" in d])
    return jsonschema.Draft7Validator(docs["bom-1.6.schema.json"], registry=reg)


def _schema_errors(kind: str, doc: dict, limit: int = 5) -> list[str]:
    errs = sorted(_validator(kind).iter_errors(doc), key=lambda e: list(e.absolute_path))
    return [f"schema: {'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message[:200]}" for e in errs[:limit]]

def check_sarif(doc: dict) -> list[str]:
    errs = _schema_errors("sarif", doc)
    if doc.get("version") != "2.1.0":
        errs.append("SARIF version must be 2.1.0")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        return errs + ["SARIF needs at least one run"]
    for i, run in enumerate(runs):
        if not run.get("tool", {}).get("driver", {}).get("name"):
            errs.append(f"runs[{i}].tool.driver.name missing")
        for j, r in enumerate(run.get("results", []) or []):
            if not (r.get("message") or {}).get("text") and not (r.get("message") or {}).get("id"):
                errs.append(f"runs[{i}].results[{j}].message missing")
            if not r.get("locations"):
                # GitHub code scanning shows only located results
                errs.append(f"runs[{i}].results[{j}] has no location")
    return errs


def check_cyclonedx(doc: dict) -> list[str]:
    if doc.get("specVersion") != "1.6":
        return [f"specVersion must be 1.6, got {doc.get('specVersion')}"]
    return _schema_errors("cyclonedx", doc)


CHECKS = {"sarif": check_sarif, "cyclonedx": check_cyclonedx}


# ---------------------------------------------------------------- config

def load_config(path: str) -> list[dict]:
    plugins = read_json(path)["plugins"]
    for p in plugins:
        problems = []
        if p.get("input") not in INPUTS:
            problems.append(f"input must be one of {sorted(INPUTS)}")
        if not set(p.get("run_on", [])) <= EVENTS or not p.get("run_on"):
            problems.append(f"run_on must be a non-empty subset of {sorted(EVENTS)}")
        if "@sha256:" not in p.get("image", ""):
            problems.append("image must be pinned by digest")
        if not p.get("version"):
            problems.append("tool version must be recorded")
        if not set(p.get("outputs", {})) <= set(CHECKS) or not p.get("outputs"):
            problems.append(f"outputs must be a non-empty subset of {sorted(CHECKS)}")
        if p.get("network", "none") not in NETWORKS:
            problems.append(f"network must be one of {sorted(NETWORKS)}")
        rules = p.get("fetch")
        if rules and (not str(rules.get("url", "")).startswith("https://")
                      or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", str(rules.get("as", "")))):
            problems.append("fetch needs an https url and a plain file name")
        if problems:
            raise ValueError(f"plugin {p.get('name')}: " + "; ".join(problems))
    return plugins


def digest(path: Path) -> str:
    h = hashlib.sha256()
    if path.is_file():
        h.update(path.read_bytes())
    else:
        for f in sorted(q for q in path.rglob("*") if q.is_file() and ".git" not in q.parts):
            h.update(str(f.relative_to(path)).encode() + b"\0")
            h.update(hashlib.sha256(f.read_bytes()).digest())
    return h.hexdigest()


# ---------------------------------------------------------------- run

def envelope(plugin: dict, event: str) -> dict:
    return {"plugin": plugin["name"], "tool_version": plugin.get("version"), "image": plugin.get("image"),
            "input": plugin.get("input"), "event": event, "input_sha256": None, "status": None,
            "exit_code": None, "seconds": None, "outputs": {}, "errors": []}


def run(plugin: dict, input_path: str, out_dir: str, event: str, docker: str = "docker") -> dict:
    out = Path(out_dir) / plugin["name"]
    out.mkdir(parents=True, exist_ok=True)
    src = Path(input_path).resolve()
    env = envelope(plugin, event)
    env["input_sha256"] = digest(src) if src.exists() else None
    if event not in plugin["run_on"]:
        env["status"] = "skipped"
        env["errors"] = [f"not configured to run on {event}"]
        return _write(out, env)
    mount = f"{src}:/in{'/' + src.name if src.is_file() else ''}:ro"
    extra = []
    if plugin.get("fetch"):
        # rules fetched by the trusted runner, hashed, mounted read-only at /rules;
        # not committed (third-party rule licences), but the exact bytes used are recorded
        rules = out / "_rules"
        rules.mkdir(exist_ok=True)
        f = rules / plugin["fetch"]["as"]
        try:
            f.write_bytes(get_bytes(plugin["fetch"]["url"], MAX_RULES_BYTES, timeout=60))
        except (OSError, FetchError) as e:
            env.update(status="failed", errors=[f"rule fetch failed: {e}"])
            return _write(out, env)
        env["rules"] = {"url": plugin["fetch"]["url"], "sha256": hashlib.sha256(f.read_bytes()).hexdigest()}
        extra = ["-v", f"{rules.resolve()}:/rules:ro"]
    cmd = [docker, "run", "--rm", "--network", plugin.get("network", "none"),
           "--user", f"{os.getuid()}:{os.getgid()}", "-v", mount, "-v", f"{out.resolve()}:/out",
           *extra, *[a for k, v in plugin.get("env", {}).items() for a in ("-e", f"{k}={v}")],
           plugin["image"], *plugin["argv"]]
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=plugin.get("budget_min", 10) * 60)
        env["exit_code"] = p.returncode
        (out / "stderr.txt").write_text(p.stderr[-20000:])
    except subprocess.TimeoutExpired:
        env["status"] = "timeout"
    env["seconds"] = round(time.monotonic() - t0, 1)
    if env["status"] is None:
        ok_codes = set(plugin.get("ok_exit_codes", [0]))
        if env["exit_code"] not in ok_codes:
            env["errors"].append(f"exit code {env['exit_code']} not in {sorted(ok_codes)}")
        for kind, name in plugin["outputs"].items():
            f = out / name
            if not f.exists():
                env["errors"].append(f"{kind} output {name} missing")
                continue
            try:
                errs = CHECKS[kind](json.loads(f.read_text()))
            except json.JSONDecodeError as e:
                errs = [f"not JSON: {e}"]
            env["errors"] += [f"{name}: {e}" for e in errs]
            env["outputs"][kind] = str(f)
        env["status"] = "failed" if env["errors"] else "ok"
    return _write(out, env)


def _write(out: Path, env: dict) -> dict:
    (out / "status.json").write_text(json.dumps(env, indent=2))
    return env


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="devsecops.plugins")
    ap.add_argument("--config", required=True, help="trusted plugin config (default branch)")
    ap.add_argument("--event", required=True, choices=sorted(EVENTS))
    ap.add_argument("--input", action="append", default=[], metavar="KIND=PATH")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    inputs = dict(s.split("=", 1) for s in a.input)
    results = []
    for p in load_config(a.config):
        if p["input"] not in inputs:
            d = Path(a.out) / p["name"]
            d.mkdir(parents=True, exist_ok=True)
            env = envelope(p, a.event)
            env.update(status="skipped", errors=[f"no {p['input']} input given"])
            results.append(_write(d, env))
            continue
        results.append(run(p, inputs[p["input"]], a.out, a.event))
    Path(a.out, "plugins.json").write_text(json.dumps(results, indent=2))
    for r in results:
        print(f"{r['plugin']:<16} {r['status']:<8} {'; '.join(r.get('errors', []))}")
    # a plugin that could not analyse is a gap, not a pass: fail the job so it is seen
    return 1 if any(r["status"] in ("failed", "timeout") for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
