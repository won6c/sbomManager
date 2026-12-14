# SBOM Manager - Exploit Surface Analyzer

SBOM Manager is a security-oriented orchestration framework that turns passive SBOM collection into active exploit surface analysis. It correlates kernel state, binary mitigations, package vulnerabilities, daemon exposure, and runtime reachability to prioritize realistic attack paths.

## What it does

- Collects host security assets: kernel, binaries, packages, daemons, and third-party components.
- Resolves package and binary metadata into CPE/PURL identifiers.
- Enriches assets with CVE intelligence from NVD and OSV.
- Scores risk using exploitability context instead of CVE count alone.
- Persists scan history and vulnerability cache data for repeat analysis.
- Provides a FastAPI backend and a React/Vite frontend for interactive review.

## Harness architecture

```text
User -> Frontend -> API -> Core Harness / SystemCollector
                         -> Kernel Probe
                         -> Binary Probe
                         -> Package Probe
                         -> Daemon Probe
                         -> Intelligence Layer
                              -> CPE Resolver
                              -> CVE Providers
                              -> Reachability Analyzer
                              -> Risk Scoring Engine
                              -> Remediation Engine
                         -> Persistence
```

## Repository layout

```text
.
├── README.md                  # Project overview and commands
├── docs/                      # Architecture, requirements, threat model, decisions
│   ├── architecture/
│   ├── requirements/
│   ├── threat-model/
│   └── decisions/
├── scripts/                   # Repeatable build/test/verify commands
├── evaluations/
│   └── benchmarks/            # Unit, integration, and verification tests
├── memory/data/               # Local cache, scan history, test fixtures
└── src/                       # Runnable source code
    ├── main.py                # FastAPI entrypoint
    ├── core/                  # Collector, models, storage, risk engine, graph, pipeline
    ├── plugins/               # Kernel, binary, package, daemon, SBOM, intelligence probes
    └── web/frontend/          # React + Vite frontend
```

## Core principles

- Correlation over collection: assets are modeled as related graph nodes, not isolated rows.
- Exploitability focus: risk reflects privilege, network exposure, and binary mitigations (NX, PIE, RELRO), not CVE count alone.
- User-defined scope: binary scanning is path-limited to avoid system-wide lag.
- Graceful degradation: non-root execution is supported and restricted findings are marked explicitly.

## Full-stack launch

Run backend and frontend together:

```bash
./scripts/launch.sh
```

Defaults:

```text
Backend:  http://127.0.0.1:8000
Frontend: http://127.0.0.1:5173
```

Optional overrides:

```bash
BACKEND_PORT=8001 FRONTEND_PORT=5174 ./scripts/launch.sh
```

## Backend quick start

Requires Python 3.10+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export PYTHONPATH="$PWD/src:${PYTHONPATH:-}"
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

Health check:

```bash
curl http://127.0.0.1:8000/health
```

Run a scoped scan:

```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H 'Content-Type: application/json' \
  -d '{"binary_scan_paths":["/bin","/usr/bin"],"persist":true}'
```

## Frontend quick start

```bash
cd src/web/frontend
npm install
npm run dev
```

The frontend expects the API to be reachable from local development origins such as `http://localhost:5173`.

## Useful API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Backend health check |
| POST | `/scan` | Run full system collection with path-limited binary scan |
| POST | `/api/v1/intelligence/cpe` | Resolve component name/version to CPE |
| POST | `/api/v1/intelligence/cve` | Query CVEs for a CPE |
| POST | `/intelligence/cache/refresh` | Refresh or clean intelligence cache |
| GET | `/intelligence/reachability` | Check whether a binary path is loaded in process memory |
| GET | `/intelligence/osv` | Query OSV vulnerabilities by PURL |
| POST | `/intelligence/sbom/parse` | Parse a CycloneDX JSON SBOM file from a local path |
| POST | `/api/v1/packages/probe` | Probe package manifests in scoped paths |
| GET | `/api/v1/scans` | List persisted scan history |
| GET | `/api/v1/scans/{scan_id}` | Fetch a persisted scan result |
| GET | `/api/v1/scans/compare/{base_scan_id}/{target_scan_id}` | Compare two persisted scans |

## Testing and verification

```bash
./scripts/build.sh
./scripts/test.sh
./scripts/verify.sh
```

Targeted verification scripts are under `evaluations/benchmarks/verify_*.py` for probing individual components such as kernel, daemons, binaries, CPE resolution, CVSS extraction, and scan results.

## Risk model

Risk is scored per asset as `Impact x Feasibility` (each 1-10, so 1-100), a TARA-style split adapted to host attack surface:

| Factor | What the code uses |
|---|---|
| Impact | Highest severity among the asset's CVEs (CVSS score when present, otherwise the severity label), weighted by whether the asset runs as root |
| Feasibility | Base 5. Daemons: +3 if bound externally, +1 if internal. Binaries: missing NX / PIE / full RELRO raise it, present ones lower it; setuid/setgid adds 2. Clamped to 1-10 |

Not part of the score (yet): runtime reachability (`is_reachable`, whether the binary is mapped in a live process) is collected and shown, but does not change the score. Kernel mitigations (KASLR/SMEP/SMAP) are reported by the kernel probe only. The weights are heuristics and have not been calibrated against real exploitation data.

## Accuracy notes

Offline regression tests in `evaluations/benchmarks/test_regressions.py` pin down identification and scoring defects found while reviewing earlier scans:

- CVEs are requested from NVD with `isVulnerable`, so CVEs where a product is only the platform (e.g. postgresql-ocaml on PostgreSQL) are excluded.
- CPEs are resolved against the official NVD CPE dictionary; unknown products are left unresolved instead of receiving an invented CPE. Port names (`http-alt`, `ssh`) are never treated as product names.
- OSV CVSS vectors are converted to base scores (CVSS v3.x).

Known limitation: matching is version-based. Distribution packages often backport security fixes without changing the upstream version, so CVEs reported for a distro package can already be fixed.

## Notes

- Some probes return richer data when run with elevated privileges.
- Restricted fields should degrade to explicit privilege-restricted states rather than failing the full scan.
- Binary scanning should remain scoped to user-provided paths.
- Local cache and generated scan data under `memory/data/` should not be treated as authoritative security evidence without verification.
