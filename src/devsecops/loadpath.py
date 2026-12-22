"""Static load path of a container's entry point: which packages the program the image starts
actually loads, read from the files alone (no run, no emulation).

From the image config (Entrypoint + Cmd, Env PATH / LD_LIBRARY_PATH):
  1. the program: argv[0] looked up on PATH; a "#!" script hands over to its interpreter
     ("/usr/bin/env X" looks X up on PATH); "sh -c '...'" is a shell command: its first word is
     followed as a best effort and the result is labelled so
  2. ELF closure: PT_INTERP and DT_NEEDED, searched like ld.so does (DT_RPATH when there is no
     DT_RUNPATH, LD_LIBRARY_PATH, DT_RUNPATH, $ORIGIN, /etc/ld.so.conf and its includes, the default
     directories; musl: /etc/ld-musl-<arch>.path or /lib:/usr/local/lib:/usr/lib)
  3. every loaded file mapped to the package that installed it (catalog.py file lists)

Output per package: loaded (with the files) or not-seen. This orders work; it never removes a
finding. Not seen: dlopen() (NSS modules, Python extension modules, plugins), programs the entry
point executes later, and anything an interpreter imports. A package marked not-seen can still run.
"""
from __future__ import annotations

import io
import shlex
import struct
from collections import deque

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
GLIBC_DEFAULT = ["/lib", "/usr/lib", "/lib64", "/usr/lib64"]
MUSL_DEFAULT = ["/lib", "/usr/local/lib", "/usr/lib"]
SHELLS = {"sh", "bash", "dash", "ash", "busybox"}


def _env(config: dict) -> dict:
    return dict(e.split("=", 1) for e in (config.get("Env") or []) if "=" in e)


def _which(res, name: str, path: str) -> str | None:
    if "/" in name:
        return res.resolve(name)
    for d in path.split(":"):
        hit = res.resolve(f"{d.rstrip('/')}/{name}") if d else None
        if hit:
            return hit
    return None


def _ld_so_conf(res, path="/etc/ld.so.conf", depth=0) -> list[str]:
    if depth > 8:
        return []
    real = res.resolve(path)
    if not real:
        return []
    out = []
    for line in res.by_path(real).read().decode("utf-8", "replace").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("include "):
            import fnmatch
            pat = line.split(None, 1)[1]
            pat = pat if pat.startswith("/") else "/etc/" + pat
            prefix = pat.rsplit("/", 1)[0] + "/"             # only files in the include's directory
            for f in sorted(x.location.path for x in res if x.location.path.startswith(prefix)):
                if fnmatch.fnmatchcase(f, pat):
                    out += _ld_so_conf(res, f, depth + 1)
        else:
            out.append(line)
    return out


def _musl_path(res, interp: str) -> list[str] | None:
    if "ld-musl-" not in interp:
        return None
    arch = interp.rsplit("ld-musl-", 1)[1].split(".so", 1)[0]
    real = res.resolve(f"/etc/ld-musl-{arch}.path")
    if real:
        txt = res.by_path(real).read().decode("utf-8", "replace")
        return [d for d in txt.replace(":", "\n").split() if d]
    return MUSL_DEFAULT


def _dyn(raw: bytes) -> dict | None:
    try:
        elf = ELFFile(io.BytesIO(raw))
        info = {"interp": None, "needed": [], "rpath": [], "runpath": []}
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_INTERP":
                info["interp"] = seg.get_interp_name()
        for sec in elf.iter_sections():
            if isinstance(sec, DynamicSection):
                for t in sec.iter_tags():
                    if t.entry.d_tag == "DT_NEEDED":
                        info["needed"].append(t.needed)
                    elif t.entry.d_tag == "DT_RPATH":
                        info["rpath"] += t.rpath.split(":")
                    elif t.entry.d_tag == "DT_RUNPATH":
                        info["runpath"] += t.runpath.split(":")
        return info
    except (ELFError, ValueError, KeyError, IndexError, AttributeError, struct.error, EOFError):
        return None                                  # malformed ELF: treated as not dynamic


def _program(res, config: dict) -> tuple[str | None, list[str], list[str]]:
    """(resolved program path, notes, chain of files that led to it)."""
    env = _env(config)
    argv = list(config.get("Entrypoint") or []) + list(config.get("Cmd") or [])
    notes, chain = [], []
    if not argv:
        return None, ["image config has no Entrypoint or Cmd"], chain
    base = argv[0].rsplit("/", 1)[-1]
    if base in SHELLS and len(argv) >= 3 and argv[1] == "-c":
        try:
            words = shlex.split(argv[2], posix=True) if argv[2].strip() else []
        except ValueError:                           # unbalanced quotes: not followed
            words = []
            notes.append("shell command could not be parsed; only the shell itself is followed")
        words = [w for w in words if "=" not in w.split("/")[0]][:1]      # skip VAR=value prefixes
        notes.append("shell command (sh -c): followed its first word only, best effort")
        sh = _which(res, argv[0], env.get("PATH", DEFAULT_PATH))
        if sh:
            chain.append(sh)
        if words and words[0] not in ("exec",):
            argv = words
        elif len(words) == 0:
            return sh, notes, chain
    prog = _which(res, argv[0], env.get("PATH", DEFAULT_PATH))
    for _ in range(4):                               # script -> interpreter (bounded)
        if not prog:
            notes.append(f"{argv[0]} not found on PATH")
            return None, notes, chain
        head = res.by_path(prog).read()[:256]
        if not head.startswith(b"#!"):
            return prog, notes, chain
        chain.append(prog)
        line = head[2:].split(b"\n", 1)[0].decode("utf-8", "replace").split()
        if not line:
            return None, notes + ["empty #! line"], chain
        if line[0].rsplit("/", 1)[-1] == "env" and len(line) > 1:
            args = [w for w in line[1:] if not w.startswith("-")]
            prog = _which(res, args[0], env.get("PATH", DEFAULT_PATH)) if args else None
        else:
            prog = res.resolve(line[0])
        notes.append(f"script {chain[-1]} runs {line}: what the interpreter imports is not seen")
    return prog, notes, chain


def closure(res, config: dict) -> dict:
    prog, notes, chain = _program(res, config)
    env = _env(config)
    loaded: dict[str, str] = {}             # real path -> why (needed name or role)
    unresolved: list[dict] = []
    for c in chain:
        loaded[c] = "entry chain"
    if not prog:
        return {"program": None, "loaded": loaded, "unresolved": unresolved, "notes": notes}
    root = _dyn(res.by_path(prog).read())
    loaded[prog] = "program"
    if root is None:
        notes.append("program is not a dynamic ELF")
        return {"program": prog, "loaded": loaded, "unresolved": unresolved, "notes": notes}
    interp = root["interp"]
    musl = _musl_path(res, interp) if interp else None
    sys_dirs = musl if musl is not None else _ld_so_conf(res) + GLIBC_DEFAULT
    if interp:
        ri = res.resolve(interp)
        if ri:
            loaded[ri] = "PT_INTERP"
        else:
            unresolved.append({"name": interp, "needed_by": prog, "kind": "interpreter"})
    ld_lib = [d for d in env.get("LD_LIBRARY_PATH", "").split(":") if d]

    def sub(ds, obj):
        origin = obj.rsplit("/", 1)[0] or "/"
        return [d.replace("$ORIGIN", origin).replace("${ORIGIN}", origin) for d in ds if d]
    # glibc: an object without DT_RUNPATH searches its own DT_RPATH, then the DT_RPATH of the objects
    # that loaded it up to the executable; DT_RUNPATH applies to the object's own DT_NEEDED only
    queue = deque([(prog, root, [])])
    seen = {prog}
    while queue:
        path, info, inherited = queue.popleft()
        own_rpath = sub(info["rpath"], path)
        dirs = ((own_rpath + inherited) if not info["runpath"] else []) + ld_lib + sub(info["runpath"], path) + sys_dirs
        chain_rpath = own_rpath + inherited
        for name in info["needed"]:
            hit = res.resolve(name) if "/" in name else next(
                (r for d in dirs for r in [res.resolve(f"{d.rstrip('/')}/{name}")] if r), None)
            if not hit:
                unresolved.append({"name": name, "needed_by": path, "kind": "DT_NEEDED"})
                continue
            loaded.setdefault(hit, name)
            if hit not in seen:
                seen.add(hit)
                sub_info = _dyn(res.by_path(hit).read())
                if sub_info:
                    queue.append((hit, sub_info, chain_rpath))
    return {"program": prog, "interpreter": interp, "loaded": loaded, "unresolved": unresolved, "notes": notes}


def by_package(res, pkgs, loaded: dict[str, str]) -> list[dict]:
    """Map loaded files to packages through each package's file list (paths resolved the same way)."""
    owner: dict[str, list] = {}
    for p in pkgs:
        for f in set(p.files):
            # parents followed (merged /usr), the last component not: a package that ships only a
            # symlink to a library does not own the library
            r = res.resolve(f, follow_last=False)
            if r and r not in res.links and p not in owner.get(r, []):
                owner.setdefault(r, []).append(p)
    rows = []
    hit = {id(p): [] for p in pkgs}
    for path in loaded:
        for p in owner.get(path, []):
            hit[id(p)].append(path)
    for p in pkgs:
        rows.append({"ecosystem": p.ecosystem, "name": p.name, "version": p.version,
                     "entrypoint_load": "loaded" if hit[id(p)] else "not-seen", "files": sorted(hit[id(p)])})
    unowned = sorted(x for x in loaded if x not in owner)
    return rows + ([{"ecosystem": None, "name": None, "version": None, "entrypoint_load": "loaded-unowned",
                     "files": unowned}] if unowned else [])


def analyse(source: str, config: dict) -> dict:
    from binsbom.source import open_source

    from .catalog import apk, dpkg, python
    with open_source(source, hardlinks=True) as res:
        cl = closure(res, config)
        pkgs = dpkg(res) + apk(res) + python(res)
        rows = by_package(res, pkgs, cl["loaded"])
    return {"entry": {"Entrypoint": config.get("Entrypoint"), "Cmd": config.get("Cmd")}, **cl,
            "packages": rows,
            "summary": {"loaded_files": len(cl["loaded"]), "unresolved": len(cl["unresolved"]),
                        "packages_loaded": sum(r["entrypoint_load"] == "loaded" for r in rows),
                        "packages_not_seen": sum(r["entrypoint_load"] == "not-seen" for r in rows)},
            "limits": "dlopen, later exec, and interpreter imports are not seen: not-seen is not 'unused'"}


def image_config(doc) -> dict:
    """Accepts `docker image inspect` output (a list), its Config object, or an OCI image config."""
    if isinstance(doc, list):
        doc = doc[0]
    return doc.get("Config") or doc.get("config") or doc


def main(argv=None) -> int:
    import argparse
    import json

    from .jsonio import read_json, write_json
    ap = argparse.ArgumentParser(prog="devsecops.loadpath")
    ap.add_argument("source", help="root file system: dir:PATH | tar:PATH")
    ap.add_argument("--config", required=True, help="docker image inspect JSON or OCI image config")
    ap.add_argument("-o", "--out", required=True)
    a = ap.parse_args(argv)
    r = analyse(a.source, image_config(read_json(a.config)))
    write_json(a.out, r)
    print(json.dumps({"program": r["program"], **r["summary"], "notes": r["notes"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
