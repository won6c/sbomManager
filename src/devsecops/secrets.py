"""Secret scanning without Gitleaks: a working tree (or extracted root file system).

Rules are the token formats issuers document (fixed prefixes, lengths, checksummed shapes) plus one
generic rule (an assignment to a secret-like name whose value is long, high-entropy and not a
placeholder). Output never contains a secret: each finding carries the rule, file, line, a sha256
fingerprint of the value and its first four characters.

Allowlist (trusted file, default branch): {"paths": [glob, ...], "fingerprints": [sha256, ...]} with a
reason each; the same shape Gitleaks' baseline serves.
"""
from __future__ import annotations

import fnmatch
import hashlib
import math
import os
import re
from collections import Counter
from dataclasses import dataclass

MAX_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}

# (id, description, regex, group holding the secret)
RULES: list[tuple[str, str, re.Pattern, int]] = [
    # body: base64 lines and RFC 1421 headers only (Proc-Type, DEK-Info), so a header string quoted in
    # code ("-----BEGIN PRIVATE KEY-----" ... "-----END ") does not match; checked again in _real_pem
    ("private-key", "PEM private key",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[ \t]*\r?\n"
                r"((?:[A-Za-z-]+:[^\n]*\r?\n|[ \t]*[A-Za-z0-9+/=]+[ \t]*\r?\n|[ \t]*\r?\n)+?)"
                r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"), 0),
    ("aws-access-key-id", "AWS access key ID", re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b"), 1),
    ("aws-secret-access-key", "AWS secret access key next to an AWS name",
     re.compile(r"(?i)aws.{0,20}?(?:secret|sk).{0,20}?['\"=:\s]([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"), 1),
    ("github-token", "GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36})\b"), 1),
    ("github-fine-grained-pat", "GitHub fine-grained PAT", re.compile(r"\b(github_pat_[A-Za-z0-9_]{82})\b"), 1),
    ("gitlab-pat", "GitLab personal access token", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20})\b"), 1),
    ("slack-token", "Slack token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), 1),
    ("slack-webhook", "Slack incoming webhook",
     re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})"), 1),
    ("google-api-key", "Google API key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"), 1),
    ("gcp-service-account", "GCP service account key file",
     re.compile(r"\"type\"\s*:\s*\"service_account\"[\s\S]{0,2000}?\"private_key\"\s*:\s*\"(-----BEGIN[^\"]{40,})\""), 1),
    ("stripe-live-key", "Stripe live secret key", re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"), 1),
    ("npm-token", "npm access token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), 1),
    ("anthropic-api-key", "Anthropic API key", re.compile(r"\b(sk-ant-[a-z0-9]{2,8}-[A-Za-z0-9_-]{80,})"), 1),
    ("openai-api-key", "OpenAI API key",
     re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})"), 1),
    ("jwt", "JSON Web Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"), 1),
]
GENERIC = re.compile(r"(?i)\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key))"
                     r"\s*[:=]\s*['\"]([^'\"\s]{12,200})['\"]")
PLACEHOLDER = re.compile(r"(?i)(example|sample|dummy|changeme|change_me|your[_-]|placeholder|xxxx|\*\*\*|"
                         r"<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|%\(|test|fake|redacted|null|none)")
ENTROPY_MIN = 3.5


def entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


@dataclass
class Finding:
    rule: str
    description: str
    path: str
    line: int
    fingerprint: str
    preview: str

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def _real_pem(body: str) -> bool:
    b64 = "".join(x.strip() for x in body.splitlines() if x.strip() and ":" not in x)
    return len(b64) >= 64


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(text: str, path: str) -> list[Finding]:
    out, seen = [], set()

    def add(rule, desc, value, pos):
        fp = hashlib.sha256(value.encode()).hexdigest()
        if (fp, path) not in seen:
            seen.add((fp, path))
            out.append(Finding(rule, desc, path, _line(text, pos), fp, value[:4] + "…"))
    for rid, desc, rx, g in RULES:
        for m in rx.finditer(text):
            if rid == "private-key" and not _real_pem(m.group(1)):
                continue
            add(rid, desc, m.group(g), m.start(g))
    for m in GENERIC.finditer(text):
        value = m.group(2)
        if PLACEHOLDER.search(value) or entropy(value) < ENTROPY_MIN:
            continue
        if any(f.line == _line(text, m.start(2)) for f in out):      # already named by a specific rule
            continue
        add("generic-secret-assignment", f"high-entropy value assigned to {m.group(1)}", value, m.start(2))
    return out


def _text(raw: bytes) -> str | None:
    if b"\x00" in raw[:8192]:
        return None                       # binary
    return raw.decode("utf-8", "replace")


def scan_dir(root: str, allow: dict | None = None) -> dict:
    allow = allow or {}
    paths = [p["glob"] if isinstance(p, dict) else p for p in allow.get("paths", [])]
    fps = {f["fingerprint"] if isinstance(f, dict) else f for f in allow.get("fingerprints", [])}
    findings, allowed, files = [], 0, 0
    for d, dirs, names in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for n in sorted(names):
            full = os.path.join(d, n)
            rel = "/" + os.path.relpath(full, root)
            try:
                if os.path.islink(full) or os.path.getsize(full) > MAX_BYTES:
                    continue
                with open(full, "rb") as f:
                    text = _text(f.read())
            except OSError:
                continue
            if text is None:
                continue
            files += 1
            for fd in scan_text(text, rel):
                if fd.fingerprint in fps or any(fnmatch.fnmatchcase(rel, g) for g in paths):
                    allowed += 1
                else:
                    findings.append(fd)
    return {"files_scanned": files, "allowlisted": allowed, "findings": [f.as_dict() for f in findings]}


def sarif(res: dict) -> dict:
    rules = {f["rule"]: f["description"] for f in res["findings"]}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "devsecops-secrets", "rules": [
                {"id": r, "shortDescription": {"text": d}} for r, d in sorted(rules.items())]}},
                "results": [{"ruleId": f["rule"], "level": "error",
                             "message": {"text": f"{f['description']} (fingerprint {f['fingerprint'][:16]})"},
                             "partialFingerprints": {"secretSha256": f["fingerprint"]},
                             "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["path"].lstrip("/")},
                                                                 "region": {"startLine": f["line"]}}}]}
                            for f in res["findings"]]}]}


def main(argv=None) -> int:
    import argparse
    import json

    from .jsonio import read_json, write_json
    ap = argparse.ArgumentParser(prog="devsecops.secrets")
    ap.add_argument("root")
    ap.add_argument("--allow", help="trusted allowlist JSON {paths:[...], fingerprints:[...]}")
    ap.add_argument("--json"); ap.add_argument("--sarif")
    ap.add_argument("--fail", action="store_true", help="exit 1 when anything is found")
    a = ap.parse_args(argv)
    res = scan_dir(a.root, read_json(a.allow) if a.allow else None)
    if a.json:
        write_json(a.json, res)
    if a.sarif:
        write_json(a.sarif, sarif(res))
    print(json.dumps({"files": res["files_scanned"], "findings": len(res["findings"]),
                      "allowlisted": res["allowlisted"],
                      "by_rule": dict(Counter(f["rule"] for f in res["findings"]))}))
    return 1 if a.fail and res["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
