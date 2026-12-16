"""Static load path from an image entry point (real ELF files built with the host compiler)."""
import shutil
import subprocess

import pytest

from binsbom.source import open_source
from devsecops.catalog import Pkg
from devsecops.loadpath import by_package, closure, image_config

pytestmark = pytest.mark.skipif(shutil.which("gcc") is None, reason="needs gcc to build test ELFs")


def _cc(out, src, *args):
    subprocess.run(["gcc", "-x", "c", "-", "-o", str(out), *args], input=src.encode(), check=True,
                   capture_output=True)


@pytest.fixture(scope="module")
def rootfs(tmp_path_factory):
    r = tmp_path_factory.mktemp("lp")
    (r / "opt/app/lib").mkdir(parents=True)
    (r / "usr/bin").mkdir(parents=True)
    (r / "usr/lib").mkdir(parents=True)
    (r / "usr/share/unused").mkdir(parents=True)
    _cc(r / "usr/lib/libb.so", "int b(void){return 2;}", "-shared", "-fPIC", "-Wl,-soname,libb.so")
    _cc(r / "opt/app/lib/liba.so", "int b(void); int a(void){return b();}", "-shared", "-fPIC",
        "-Wl,-soname,liba.so", f"-L{r}/usr/lib", "-lb")
    _cc(r / "opt/app/server", "int a(void); int main(void){return a();}", f"-L{r}/opt/app/lib", "-la",
        "-Wl,-rpath,$ORIGIN/lib", "-Wl,--enable-new-dtags", f"-Wl,-rpath-link,{r}/usr/lib")
    _cc(r / "usr/share/unused/tool", "int main(void){return 0;}")
    (r / "usr/bin/start").write_text("#!/usr/bin/env server-wrapper\n")
    (r / "usr/bin/server-wrapper").symlink_to("/opt/app/server")
    return r


def test_runpath_origin_and_transitive_needed(rootfs):
    res = open_source(f"dir:{rootfs}")
    cl = closure(res, {"Entrypoint": ["/opt/app/server"]})
    assert cl["program"] == "/opt/app/server"
    assert {"/opt/app/lib/liba.so", "/usr/lib/libb.so"} <= set(cl["loaded"])     # $ORIGIN, then default dirs
    names = {u["name"] for u in cl["unresolved"]}
    assert "libc.so.6" in names                    # not in this tiny root fs: reported, never invented


def test_script_env_and_path_lookup(rootfs):
    res = open_source(f"dir:{rootfs}")
    cl = closure(res, {"Cmd": ["start"], "Env": ["PATH=/usr/bin"]})
    assert cl["program"] == "/opt/app/server" and "/usr/bin/start" in cl["loaded"]
    assert any("interpreter imports" in n for n in cl["notes"])


def test_shell_command_is_labelled_best_effort(rootfs):
    res = open_source(f"dir:{rootfs}")
    cl = closure(res, {"Entrypoint": ["sh", "-c", "FOO=1 /opt/app/server --port 80"], "Env": ["PATH=/usr/bin"]})
    assert cl["program"] == "/opt/app/server"
    assert any("best effort" in n for n in cl["notes"])


def test_packages_loaded_or_not_seen(rootfs):
    res = open_source(f"dir:{rootfs}")
    cl = closure(res, {"Entrypoint": ["/opt/app/server"]})
    pkgs = [Pkg("deb", "app", "1", files=["/opt/app/server", "/opt/app/lib/liba.so"]),
            Pkg("deb", "libb", "1", files=["/usr/lib/libb.so"]),
            Pkg("deb", "tools", "1", files=["/usr/share/unused/tool"]),
            Pkg("deb", "wrapper", "1", files=["/usr/bin/server-wrapper"])]     # owns only a symlink
    rows = {r["name"]: r["entrypoint_load"] for r in by_package(res, pkgs, cl["loaded"])}
    assert rows == {"app": "loaded", "libb": "loaded", "tools": "not-seen", "wrapper": "not-seen"}


def test_missing_program_and_config_shapes(rootfs):
    res = open_source(f"dir:{rootfs}")
    assert closure(res, {"Cmd": ["nope"]})["program"] is None
    assert closure(res, {})["notes"] == ["image config has no Entrypoint or Cmd"]
    assert image_config([{"Config": {"Cmd": ["x"]}}]) == {"Cmd": ["x"]}
    assert image_config({"config": {"Cmd": ["y"]}}) == {"Cmd": ["y"]}


def test_rpath_is_inherited_and_bad_inputs_do_not_crash(tmp_path):
    r = tmp_path / "rp"
    for d in ("opt/lib", "opt/bin", "usr/lib"):
        (r / d).mkdir(parents=True)
    _cc(r / "opt/lib/libdeep.so", "int d(void){return 4;}", "-shared", "-fPIC", "-Wl,-soname,libdeep.so")
    _cc(r / "usr/lib/libmid.so", "int d(void); int m(void){return d();}", "-shared", "-fPIC",
        "-Wl,-soname,libmid.so", f"-L{r}/opt/lib", "-ldeep")
    # DT_RPATH (old tags) on the executable only: libmid finds libdeep through it, as glibc does
    _cc(r / "opt/bin/app", "int m(void); int main(void){return m();}", f"-L{r}/usr/lib", "-lmid",
        "-Wl,-rpath,/opt/lib", "-Wl,--disable-new-dtags", f"-Wl,-rpath-link,{r}/opt/lib")
    (r / "usr/lib/libbroken.so").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 20)
    res = open_source(f"dir:{r}")
    cl = closure(res, {"Entrypoint": ["/opt/bin/app"]})
    assert "/opt/lib/libdeep.so" in cl["loaded"]
    bad = closure(res, {"Entrypoint": ["sh", "-c", "echo 'unbalanced"]})
    assert any("could not be parsed" in n for n in bad["notes"])
    from devsecops.loadpath import _dyn
    assert _dyn((r / "usr/lib/libbroken.so").read_bytes()) is None
