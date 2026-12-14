"""Binary SBOM for statically linked ELF.

Identifies embedded libraries and their versions from function bytes rather
than banner strings, then decides per CVE whether the code the fix touched is
linked into the binary at all.
"""
