"""v4 host / framework exclusion (presence5 PLAN §2.2; fixed before sampling).

A file that declares it is loaded by a host program, or that embeds a language runtime, is not that
host's or runtime's own file. The evidence is the file's own dynamic symbols:

| evidence in the file                                   | not the producer        |
|--------------------------------------------------------|-------------------------|
| defines `ADDON_Create` (Kodi add-on entry)             | kodi                    |
| defines `caml_startup` / `caml_startup_*` (OCaml exe)  | ocaml                   |
| defines R_init_X / PyInit_X with some X that is not    | rcpp, pybind11, cython  |
| the framework's own module name                        |                         |

Not in the table: nginx, php8.2 and obs-studio build modules of their own from the same source
(libnginx-mod-*, php8.2-*, obs-plugins), so the module's entry symbol does not rule the host out.
Known cost: the OCaml compiler's own native programs are ruled out as `ocaml` too.

An excluded source can still be a candidate and is still checked; it just cannot be the top-1.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

FRAMEWORKS = {"rcpp": ("rcpp",), "pybind11": ("pybind11", "_pybind11"), "cython": ("cython",)}
_MODULE = re.compile(r"^(?:R_init_|PyInit_)(.+)$")


def excluded(exports: Iterable[str], imports: Iterable[str]) -> set[str]:
    ex = set(exports)
    out: set[str] = set()
    if "ADDON_Create" in ex:
        out.add("kodi")
    if any(s == "caml_startup" or s.startswith("caml_startup_") for s in ex):
        out.add("ocaml")
    toks = {m.group(1).lower() for m in map(_MODULE.match, ex) if m}
    if toks:
        for src, own in FRAMEWORKS.items():
            if not toks <= set(own):
                out.add(src)
    return out
