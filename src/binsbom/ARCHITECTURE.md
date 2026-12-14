# binsbom architecture

The shape follows [Syft](https://github.com/anchore/syft): a **source** is
resolved to files, independent **catalogers** each look at the files and
return packages and relationships, and an encoder writes the SBOM. What
differs is what the catalogers can see and what happens after cataloging.

```
source.py          dir: | file: | tar:  ->  Resolver (path / basename lookup, lazy reads, tar never extracted)
  │
  ├─ catalogers/apk_db.py          /lib/apk/db/installed            (Syft: apk-db-cataloger)
  ├─ catalogers/elf_note.py        .note.package, FDO JSON           (Syft: elf-binary-package-cataloger)
  ├─ catalogers/version_string.py  version strings in every ELF      (Syft: binary-classifier-cataloger, minus the file-name gate)
  ├─ catalogers/fingerprint.py     code + read-only tables of static libraries   (no Syft equivalent)
  └─ catalogers/elf_deps.py        DT_NEEDED -> dependency-of edges
  │
pipeline.py        merge per (file, library): intersect versions, keep every cataloger's evidence,
                   settle disagreements, link binary findings to the package DB entry that owns the file,
                   then decide every CVE against the code that is actually linked
  │
sbom.py            CycloneDX 1.6: file components with nested libraries, evidence.identity
                   (technique + confidence per cataloger), occurrences with offsets,
                   dependencies, vulnerabilities with a VEX analysis
```

## Where it departs from Syft, and why

| | Syft 1.57 | binsbom |
|---|---|---|
| Library inside an arbitrary program | Classifiers run only on files whose **name** matches (`**/openssl`, `**/busybox`); a static OpenSSL in `ssl-probe` is not looked at | Every classifier runs on every ELF. A string alone can be quoted text, so a string-only finding is reported at confidence 0.3 |
| No version string at all (stripped, `-ffunction-sections -Wl,--gc-sections`, banner removed) | Not found | Relocation-masked function fingerprints + read-only tables, built from the library's own `.a` per release and toolchain |
| Version evidence | One `foundBy` per package | Every cataloger that agreed, each with technique and confidence; combined confidence is noisy-or |
| Two catalogers disagree on the version | n/a | A declared version the DB has never fingerprinted is believed (an unseen release looks like its neighbour); a known version contradicted by the code is kept as a recorded conflict, code wins |
| Vulnerabilities | Out of scope (Grype matches the SBOM by version) | In the same pass, because the decision needs the binary: is the function the fix changed linked at all? `not_affected` + `code_not_present` / `requires_configuration` only when the absence is provable |

## When absence is claimed

`not_affected` is the claim that matters (it removes work), so it is gated:

1. The library was identified by fingerprint with a function of at least
   512 fixed bytes, and fewer than 1% of matched pieces contradict the version.
2. The DB would have recognised the CVE's function (by a big or a small pattern),
   and nothing matching its small pattern occurs anywhere in the code.
3. No unexplained run of code inside the library's range is big enough to be
   that function (`GAP_FRACTION`). An unseen release or toolchain leaves such
   runs; with the exact release in the DB they are small (`EXACT_MAX_GAP`).
   Bytes count as explained when an identified function covers them, or when
   a smaller function of the same build matches exactly where the previous
   one ends (the linker lays an object's functions out back to back). `ud2`
   trap stubs, alignment NOPs and gcc's `.cold` fragments are not counted.
4. Absence is decided per candidate release that is inside the CVE's range;
   a release the DB has never seen can prove nothing.
5. `requires_configuration` (function not compiled in this build) only when
   the whole library range is explained.

Otherwise the verdict stays `in_triage` with the reason.
