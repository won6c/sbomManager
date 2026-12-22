"""python -m devsecops <step> [args]: one entry point for every step.

The per-module entry points (python -m devsecops.gate ...) stay: CI and the scripts call them.
"""
from __future__ import annotations

import importlib
import sys

STEPS = {
    "catalog": "packages from dpkg/apk/python databases, without Syft (+ --verify file integrity)",
    "vulnmatch": "Debian tracker / Alpine secdb matching without Grype, and a cross-check with Grype",
    "secrets": "secret scanning without Gitleaks (issuer token formats + generic high-entropy rule)",
    "loadpath": "what the image's entry point loads (static ELF closure), per package; ordering only",
    "presence": "static libraries inside ELF files (binsbom presence DB)",
    "openworld_presence": "what built each ELF: own strings -> name -> check against that project's source",
    "buildinfo": "self-reported build records (linker map + dpkg), review-only",
    "merge": "Syft SBOM + presence + build records -> artifact SBOM and the scanner's input",
    "drift": "source SBOM vs shipped artifact SBOM",
    "gate": "PR gate over Grype results (fail-closed provenance rule)",
    "elf_hardening": "NX, PIE, RELRO, canary, FORTIFY per ELF file",
    "firmware": "firmware root file system, certificates, summary",
    "crypto_inventory": "cryptographic constant tables (experimental CBOM)",
    "plugins": "run optional scanners from the trusted plugin config",
}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help") or argv[0] not in STEPS:
        if argv and argv[0] not in ("-h", "--help"):
            print(f"unknown step: {argv[0]}", file=sys.stderr)
        print("usage: python -m devsecops <step> [args]\n\nsteps:")
        for name, what in STEPS.items():
            print(f"  {name:<17} {what}")
        return 0 if argv[:1] in (["-h"], ["--help"]) else 2
    return importlib.import_module(f"devsecops.{argv[0]}").main(argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
