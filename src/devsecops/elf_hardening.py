"""ELF hardening check (checksec-style), every item in four states.

  present | absent | unknown | n/a     (+ a detail string saying why)

Read from headers, program headers, the dynamic section and symbol tables only;
nothing is executed. Where the evidence cannot exist in this kind of file the
answer is unknown or n/a, never absent:

  NX       PT_GNU_STACK without PF_X -> present; with PF_X -> absent. Missing
           PT_GNU_STACK -> absent on x86/x86-64 (the kernel then makes the stack
           executable), unknown elsewhere.
  PIE      ET_EXEC -> absent; ET_DYN with an interpreter or DF_1_PIE -> present;
           a shared library -> n/a.
  RELRO    PT_GNU_RELRO + BIND_NOW -> present (full); PT_GNU_RELRO only -> present
           (partial); none -> absent. Static non-PIE executables -> n/a.
  canary   __stack_chk_fail / __stack_chk_guard referenced -> present. Not
           referenced: absent if a symbol table exists, unknown if stripped.
  FORTIFY  *_chk references -> present. musl (OpenWrt, Alpine) fortifies inline
           through fortify-headers without *_chk symbols -> unknown. glibc:
           fortifiable functions imported but no *_chk -> absent; none imported
           -> n/a. Stripped static -> unknown.
"""
from __future__ import annotations

import io
import json
import os
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.constants import P_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

ITEMS = ("nx", "pie", "relro", "canary", "fortify")
CANARY_SYMS = {"__stack_chk_fail", "__stack_chk_fail_local", "__stack_chk_guard"}
# functions glibc's _FORTIFY_SOURCE replaces with a *_chk variant
FORTIFIABLE = {"memcpy", "memmove", "mempcpy", "memset", "strcpy", "stpcpy", "strncpy", "strcat", "strncat",
               "sprintf", "snprintf", "vsprintf", "vsnprintf", "printf", "fprintf", "vprintf", "vfprintf",
               "gets", "fgets", "read", "pread", "recv", "recvfrom", "realpath", "getcwd", "wcscpy", "poll"}
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000


def _dynamic_symbols(dyn):
    """pyelftools sizes the dynamic symbol table from the hash table, and with DT_GNU_HASH it can come out
    as 1 when no symbol is exported (a typical executable: every symbol is an import). Take the largest of
    that count, the GNU hash symoffset, and the highest symbol index any dynamic relocation uses."""
    n = dyn.num_symbols()
    try:
        _, off = dyn.get_table_offset("DT_GNU_HASH")
        if off is not None:
            stream = dyn.elffile.stream
            stream.seek(off)
            hdr = stream.read(8)
            n = max(n, int.from_bytes(hdr[4:8], "little" if dyn.elffile.little_endian else "big"))
    except (ELFError, ValueError, OSError):
        pass
    try:
        for tab in dyn.get_relocation_tables().values():
            for r in tab.iter_relocations():
                n = max(n, r["r_info_sym"] + 1)
    except (ELFError, ValueError, KeyError, AttributeError, OSError):
        pass
    for i in range(min(n, 1 << 20)):
        try:
            yield dyn.get_symbol(i)
        except (ELFError, ValueError, IndexError, OSError, UnicodeDecodeError):
            return


def _state(s: str, detail: str) -> dict:
    return {"state": s, "detail": detail}


def _drop_section_headers(raw: bytes) -> bytes | None:
    """Zero e_shoff / e_shnum / e_shstrndx so a file whose section header table is garbage (sstrip and
    friends) can still be read through its program headers."""
    if len(raw) < 0x40 or raw[4] not in (1, 2):
        return None
    b = bytearray(raw)
    if raw[4] == 2:                       # ELF64
        b[0x28:0x30] = b"\0" * 8; b[0x3C:0x40] = b"\0" * 4
    else:                                 # ELF32
        b[0x20:0x24] = b"\0" * 4; b[0x30:0x34] = b"\0" * 4
    return bytes(b)


def _open(raw: bytes):
    elf = ELFFile(io.BytesIO(raw))
    etype = elf["e_type"]
    segs = list(elf.iter_segments())
    return elf, etype, segs


def check_bytes(raw: bytes) -> dict | None:
    """None if not an ELF executable or shared object (relocatable objects, kernel modules: skipped)."""
    sections_ok = True
    try:
        elf, etype, segs = _open(raw)
    except (ELFError, ValueError, IndexError, OSError, KeyError):
        fixed = _drop_section_headers(raw)
        if fixed is None:
            return None
        try:
            elf, etype, segs = _open(fixed)
        except (ELFError, ValueError, IndexError, OSError, KeyError):
            return None
        sections_ok = False
    if etype not in ("ET_EXEC", "ET_DYN"):
        return None
    arch = elf["e_machine"]
    interp = next((s.get_interp_name() for s in segs if s["p_type"] == "PT_INTERP"), None)
    has_dynamic = any(s["p_type"] == "PT_DYNAMIC" for s in segs)
    flags = flags_1 = 0
    bind_now = False
    needed: set[str] = set()
    soname = None
    syms: set[str] = set()
    imports: set[str] = set()
    has_symtab = False
    # Dynamic tags and dynamic symbols come from PT_DYNAMIC, not section headers: firmware
    # binaries are often sstripped, leaving section headers absent or garbage.
    dyn = next((sg for sg in segs if sg["p_type"] == "PT_DYNAMIC"), None)
    if dyn is not None:
        try:
            for t in dyn.iter_tags():
                tag = t.entry.d_tag
                if tag == "DT_FLAGS":
                    flags = t.entry.d_val
                elif tag == "DT_FLAGS_1":
                    flags_1 = t.entry.d_val
                elif tag == "DT_BIND_NOW":
                    bind_now = True
                elif tag == "DT_NEEDED":
                    needed.add(t.needed)
                elif tag == "DT_SONAME":
                    soname = t.soname
            for sym in _dynamic_symbols(dyn):
                if sym.name:
                    syms.add(sym.name)
                    if sym["st_shndx"] == "SHN_UNDEF":
                        imports.add(sym.name.split("@", 1)[0])
        except (ELFError, ValueError, IndexError, KeyError, AttributeError):
            pass
    # a full symbol table only counts if section headers are sane
    try:
        st = elf.get_section_by_name(".symtab") if sections_ok else None
        if isinstance(st, SymbolTableSection) and st.num_symbols() > 0:
            has_symtab = True
            for sym in st.iter_symbols():
                if sym.name:
                    syms.add(sym.name)
    except (ELFError, ValueError, IndexError, KeyError, AttributeError, UnicodeDecodeError):
        has_symtab = False
    bind_now = bind_now or bool(flags & DF_BIND_NOW) or bool(flags_1 & DF_1_NOW)
    base = {n.split("@", 1)[0] for n in syms}
    # musl's soname is plain "libc.so" (glibc: libc.so.6)
    musl = bool(interp and "musl" in interp) or "libc.so" in needed or soname == "libc.so"
    kind = ("shared-library" if etype == "ET_DYN" and not interp and not flags_1 & DF_1_PIE
            else "executable")
    static = not has_dynamic

    out: dict = {"kind": kind, "arch": arch, "interp": interp, "static": static, "stripped": not has_symtab,
                 "section_headers": "ok" if sections_ok else "unreadable (read via program headers)"}

    gs = next((s for s in segs if s["p_type"] == "PT_GNU_STACK"), None)
    if gs is not None:
        out["nx"] = (_state("absent", "PT_GNU_STACK is executable") if gs["p_flags"] & P_FLAGS.PF_X
                     else _state("present", "PT_GNU_STACK not executable"))
    elif arch in ("EM_386", "EM_X86_64"):
        out["nx"] = _state("absent", "no PT_GNU_STACK: executable stack on x86")
    else:
        out["nx"] = _state("unknown", f"no PT_GNU_STACK; default depends on {arch}")

    if kind == "shared-library":
        out["pie"] = _state("n/a", "shared library")
    elif etype == "ET_EXEC":
        out["pie"] = _state("absent", "ET_EXEC")
    else:
        out["pie"] = _state("present", "ET_DYN with interpreter" if interp else "DF_1_PIE / static-pie")

    has_relro = any(s["p_type"] == "PT_GNU_RELRO" for s in segs)
    if static and has_relro:
        out["relro"] = _state("present", "static: PT_GNU_RELRO, applied by the libc start-up code")
    elif static and etype == "ET_EXEC":
        out["relro"] = _state("n/a", "static non-PIE executable without PT_GNU_RELRO: no dynamic relocations")
    elif has_relro:
        out["relro"] = _state("present", "full (BIND_NOW)" if bind_now else "partial (no BIND_NOW)")
    else:
        out["relro"] = _state("absent", "no PT_GNU_RELRO")

    # dynamic objects: the canary runtime must be imported; defining it (libc itself) says nothing
    canary_refs = (imports & CANARY_SYMS) if has_dynamic else (base & CANARY_SYMS)
    if canary_refs:
        out["canary"] = _state("present", "references " + ", ".join(sorted(canary_refs)))
    elif has_dynamic and base & CANARY_SYMS:
        out["canary"] = _state("unknown", "defines the stack-protector runtime (a libc), does not import it")
    elif static and not has_symtab:
        out["canary"] = _state("unknown", "stripped static binary: no symbols to look at")
    elif kind == "shared-library" and not has_symtab and not imports:
        out["canary"] = _state("unknown", "no imports readable")
    else:
        out["canary"] = _state("absent", "no stack-protector symbol referenced"
                               + ("" if has_symtab else " (dynamic symbols only)"))

    chk = sorted(n for n in base if n.startswith("__") and n.endswith("_chk"))
    if chk:
        out["fortify"] = _state("present", f"{len(chk)} *_chk functions")
    elif musl:
        out["fortify"] = _state("unknown", "musl: fortify-headers fortify inline, no *_chk symbols")
    elif has_dynamic and "__libc_start_main" in base - imports:
        out["fortify"] = _state("unknown", "a libc itself: its own code's fortification is not visible in symbols")
    elif static and not has_symtab:
        out["fortify"] = _state("unknown", "stripped static binary")
    elif imports & FORTIFIABLE:
        out["fortify"] = _state("absent", f"imports {len(imports & FORTIFIABLE)} fortifiable functions, no *_chk")
    else:
        out["fortify"] = _state("n/a", "no fortifiable function imported")
    return out


def scan_dir(root: str) -> list[dict]:
    rows = []
    rootp = Path(root)
    for dirpath, _, files in os.walk(root, followlinks=False):
        for name in files:
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            try:
                with open(p, "rb") as fh:
                    if fh.read(4) != b"\x7fELF":
                        continue
                    raw = b"\x7fELF" + fh.read()
            except OSError:
                continue
            r = check_bytes(raw)
            if r:
                rows.append({"path": "/" + str(p.relative_to(rootp)), **r})
    rows.sort(key=lambda r: r["path"])
    return rows


RULES = {
    "nx": ("ELF-NX", "Executable stack", "Link with -z noexecstack."),
    "pie": ("ELF-PIE", "Not position independent", "Build with -fPIE -pie."),
    "relro": ("ELF-RELRO", "No RELRO", "Link with -z relro -z now."),
    "canary": ("ELF-CANARY", "No stack canary", "Build with -fstack-protector-strong."),
    "fortify": ("ELF-FORTIFY", "No FORTIFY_SOURCE", "Build with -D_FORTIFY_SOURCE=2 (or 3) and -O1 or higher."),
}


def sarif(rows: list[dict], tool_version: str = "1") -> dict:
    """Only `absent` becomes a result; unknown / n/a are counted in run properties, never reported as findings.
    Location is the path inside the artifact; GitHub code scanning may not show region-less binary locations."""
    results = []
    for r in rows:
        for item in ITEMS:
            if r[item]["state"] == "absent":
                rid, title, fix = RULES[item]
                results.append({"ruleId": rid, "level": "warning",
                                "message": {"text": f"{title}: {r['path']} ({r[item]['detail']}). {fix}"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": r["path"].lstrip("/")}}}],
                                "properties": {"kind": r["kind"], "static": r["static"]}})
    counts = {i: {s: sum(r[i]["state"] == s for r in rows) for s in ("present", "absent", "unknown", "n/a")}
              for i in ITEMS}
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "devsecops-elf-hardening", "version": tool_version,
                                          "rules": [{"id": v[0], "shortDescription": {"text": v[1]},
                                                     "help": {"text": v[2]}} for v in RULES.values()]}},
                      "results": results, "properties": {"files": len(rows), "states": counts}}]}


def summary(rows: list[dict]) -> str:
    lines = ["### ELF hardening", "", f"{len(rows)} ELF executables / shared libraries", "",
             "| check | present | absent | unknown | n/a |", "|---|---|---|---|---|"]
    for i in ITEMS:
        c = {s: sum(r[i]["state"] == s for r in rows) for s in ("present", "absent", "unknown", "n/a")}
        lines.append(f"| {i} | {c['present']} | {c['absent']} | {c['unknown']} | {c['n/a']} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="devsecops.elf_hardening")
    ap.add_argument("root", help="extracted file system")
    ap.add_argument("--json", required=True); ap.add_argument("--sarif", required=True); ap.add_argument("--markdown")
    a = ap.parse_args(argv)
    rows = scan_dir(a.root)
    json.dump(rows, open(a.json, "w"), indent=2)
    json.dump(sarif(rows), open(a.sarif, "w"), indent=2)
    if a.markdown:
        open(a.markdown, "w").write(summary(rows))
    print(summary(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
