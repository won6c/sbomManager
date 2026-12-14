# Threat Model

## Security Question
Which discovered host assets create realistic, reachable attack paths when package vulnerability, binary mitigation, daemon exposure, privilege, and runtime reachability evidence are correlated?

## Asset Categories
- Kernel: version, config, KASLR/SMEP/SMAP and related mitigations.
- Binaries: scoped ELF discovery, NX/PIE/RELRO, setuid/setgid, permissions, hashes.
- Packages: package-manager metadata, exact versions, PURL/CPE mapping, OSV/NVD vulnerabilities.
- Daemons: port -> PID -> binary mapping, listening address, service identity, user context.
- Third-party/proprietary components: vendor/provenance evidence where available.

## Risk Model

```text
Risk = Impact x Feasibility   (see README "Risk model" for the exact weights)
```

- Impact: highest CVE severity (CVSS score or label) x privilege level (root vs user).
- Feasibility: daemon network exposure; binary NX/PIE/full RELRO and setuid/setgid.
- Collected but not scored yet: loaded-in-memory reachability, exploit references.
- Result: prioritized remediation and attack-path insight rather than passive SBOM inventory.
