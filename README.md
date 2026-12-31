# sbomManager

[![tests](https://github.com/won6c/sbomManager/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/won6c/sbomManager/actions/workflows/tests.yml)

A DevSecOps pipeline that checks **the artifact that ships**, not only its source, and says what a binary was built from when no
package record exists.

## The gap

SBOM tools read package databases, lockfiles, or hand-written rules for known products. A program built from source and copied into an
image has none of these. On 400 executables and libraries taken out of their Debian packages, Syft named the right project for 0 and
cve-bin-tool for 3 ([presence3](evaluations/presence3/RESULTS_presence3.md)). They are built to find known products, so this shows the size of the gap, not a ranking.

## What this repository adds

Syft, Grype, Semgrep, Gitleaks, Trivy and unblob do the scanning, from images pinned by digest. Around them:

- **Names for unknown binaries** (`openworld_presence`). It proposes a project from the file's own strings, then accepts it only if *other*
  strings of the file are in that project's source. Otherwise it gives no name and says why. No hand-made rules per product and no language model; with the pack below, no network either.
- **A gate that fails closed.** Every version carries where it came from. Only three listed origins are lowered to warnings; anything unknown blocks.
- **Source against artifact** (`drift`), and **package database against disk** (`catalog --verify`), which reports a swapped library.
- **CI split by trust.** The job that touches pull-request code cannot write; the job that can write never checks that code out.

```mermaid
flowchart LR
    SRC[(source)] --> S1[Syft]
    SRC --> IMG[(image)]
    IMG --> S2[Syft]
    IMG --> P[presence<br/>12 known libraries]
    IMG --> OW[openworld_presence<br/>names from evidence]
    S2 --> M[merge<br/>origin of every version]
    P --> M
    OW --> M
    S1 --> D[drift]
    M --> D
    M -- versioned only --> G[Grype]
    G --> GATE{gate}
```

## Results

Rules and pass limits were written down and frozen first; each test ran once, on files not used before.

| test files | right name | names that were right |
|---|---|---|
| 400 Debian files, first version | 10.25% | 89.1% |
| 400 Debian files, with the string table (engine 5) | **66.5%** [61.8, 71.3] | **97.8%** |
| 300 Alpine files, same Debian table (engine 6, `built-from`) | **59.0%** [53.7, 64.3] | **177 of 177** |

The Debian rows are different files, so their difference is not a measured gain; [each step was measured on shared files](docs/MEASUREMENTS.md).

- **When the right answer is not in the table:** of 300 Alpine files whose project Debian lacks, 11.0% [7.7, 14.7] got a `built-from` name. The limit was 15%.
- **What failed:** an earlier version broke that limit (17.7%), so its names were kept out of the SBOM on such systems. Listing every library
  linked into a program reached 59% right names where 90% was required, and was dropped ([why](evaluations/presence8/DEV8.md)).

## Limits

- Named components have no version, so they are never matched to CVEs. They answer "which products hold this code" and licence questions.
- A project Debian does not have cannot be named. An original, its copies and its close relatives share strings and can be confused.
- Go files need `--cache`. Measured on x86-64 distribution builds only, not on vendor firmware.
- Not covered: reachability, backported fixes under an upstream version, scrubbed or forged strings.

## Quick start

Python 3.10+. The pipeline scripts also need Docker.

```sh
pip install -e '.[test]'
devsecops --help                              # every step
pytest                                        # offline, about a minute
scripts/devsecops_pipeline.sh demo devsecops-demo:local out/ presence-db.json.gz     # source + image
scripts/firmware_pipeline.sh openwrt.img.gz out/fw presence-db.json.gz               # firmware image
```

## Open-world pack

Engine 6 (engine 5 plus the role of its name) needs one file, `openworld-pack.bin` (186 MB, 104 MB as the release asset `openworld-pack.bin.xz`, sha256 in
[ci/openworld-pack.sha256](ci/openworld-pack.sha256)). It holds hashes of string constants, not source text.

```sh
xz -dk openworld-pack.bin.xz
python -m devsecops.openworld_presence dir:rootfs -o names.json --pack openworld-pack.bin    # engine 6, offline
OPENWORLD_PACK=openworld-pack.bin scripts/devsecops_pipeline.sh demo devsecops-demo:local out/ presence-db.json.gz
```

- On 800 spent files it gives engine 5's measured decisions exactly (names, reasons, matched strings, weights;
  `evaluations/pack_equivalence.py`), in 0.03 s per file instead of 0.68 s (median, Go files apart).
- Go files need the source text, which the pack does not have: without `--cache` they are listed as `go-needs-source`,
  not named (17 of the 800 files). Sources outside the pack are `not-indexed`; as they cannot be compared, a close relative
  can be named where the full lookup would stay silent (1 of the 600 presence8 files).
- A name that explains less than a fifth of the file's telling strings is marked `contains`, not `built-from`. On a system
  whose os-release is not `ID=debian`, or is missing, `contains` names are only listed as `similar` hints and stay out of the SBOM
  ([presence8](evaluations/presence8/RESULTS_presence8.md)).
- A name found in a file that an OS package installed and that still matches the package's checksum is listed under `packaged` and stays out
  of the SBOM, because the package record already covers the file. If the file was changed after installation, the name stays in.
- A `contains` name says so when the file also loads that project's library from outside (`devsecops:also_loads`): then the library's own
  package may be what needs the update. The name stays. A rule that took such names out was tried on 1,000 Debian files that earlier rounds
  had used: it met 3 names, 2 of them right, so it was dropped before any test.
- Without a pack the command runs engine 4 and says so. `scripts/build_openworld_pack.py` rebuilds the file.

## Dashboard

A Django app for one's own machine: it keeps past scans, shows what is new since the last one, and lets you mark each finding as reviewed.

```sh
pip install -e '.[dashboard]'
python dashboard/manage.py migrate
python dashboard/manage.py createsuperuser          # a login is required for every page
python dashboard/manage.py import_scans out/        # a pipeline output folder, or an openworld_presence file
python dashboard/manage.py runserver                # http://127.0.0.1:8000, localhost only
```

The first page counts open vulnerabilities by severity and lists the ones to look at first: known to be exploited (KEV), then severity,
then EPSS. Each vulnerability shows its CVSS score. Closing a finding needs a reason and an end date, and every decision is kept.

A step that did not run is shown as not run, not as zero findings. A review never changes the gate, and it no longer applies when the
package version or the file changes (a file without a name is tracked by path only). After an update, run `migrate` again. The pages are in Korean and contain no script.

## More

- [The pipeline step by step](docs/PIPELINE.md), with this repository's own versions of what the standard tools do (cross-checks only)
- [All measurements](docs/MEASUREMENTS.md), including the fingerprint scanner `binsbom` and related work
- [`binsbom` architecture](src/binsbom/ARCHITECTURE.md) · [demo](demo/)
- [Planned work](TODO.md): an inventory of the servers an artifact points to

## Repository layout

```text
.github/workflows/   scan (read-only, runs on the PR) and report (trusted, default branch only)
ci/                  trusted configuration: pinned tools, plugins, gate exceptions, drift policy
demo/  examples/     small images the pipeline runs on
scripts/             pipeline entry points, frozen-round checks, table builder
src/devsecops/       pipeline steps, one command each
dashboard/           Django app over scan results
src/binsbom/         ELF identification (see src/binsbom/ARCHITECTURE.md)
evaluations/         pre-registered measurements with their plans, freezes and results; unit tests in benchmarks/
```

The project began as a host-scanning web app (FastAPI + React). That code is no longer on `main`; its last
version is at the tag `web-app-final`.
