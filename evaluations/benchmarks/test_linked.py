"""A library a file loads from outside is noted on the name (devsecops.linked)."""
import shutil
import subprocess

import pytest

from binsbom.identify import Identification
from binsbom.source import open_source
from devsecops import openworld_presence as OP
from devsecops import presence
from devsecops.linked import Linker
from devsecops.merge import merge

pytestmark = pytest.mark.skipif(not shutil.which("gcc"), reason="needs gcc")


def cc(out, src, *args):
    out.parent.mkdir(parents=True, exist_ok=True)
    c = out.parent / "t.c"
    c.write_text(src)
    subprocess.run(["gcc", "-o", str(out), str(c), *args], check=True)
    c.unlink()


@pytest.fixture(scope="module")
def root(tmp_path_factory):
    r = tmp_path_factory.mktemp("root")
    libs = r / "usr/lib/x"
    cc(libs / "libfoo.so.1.2", "int foo(void){return 1;}", "-shared", "-fPIC", "-Wl,-soname,libfoo.so.1")
    cc(libs / "libpcre2-8.so.0", "int pcre(void){return 1;}", "-shared", "-fPIC", "-Wl,-soname,libpcre2-8.so.0")
    (libs / "libfoo.so.1").symlink_to("libfoo.so.1.2")
    main = "int foo(void);int pcre(void);int main(void){return foo()+pcre();}"
    cc(r / "usr/bin/app", main, str(libs / "libfoo.so.1.2"), str(libs / "libpcre2-8.so.0"))
    cc(r / "opt/own/app", main, str(libs / "libfoo.so.1.2"), str(libs / "libpcre2-8.so.0"), "-Wl,-rpath,$ORIGIN/lib")
    cc(r / "opt/own/lib/libfoo.so.1", "int foo(void){return 2;}", "-shared", "-fPIC", "-Wl,-soname,libfoo.so.1")
    cc(r / "usr/bin/alone", "int main(void){return 0;}")
    (r / "lib").symlink_to("usr/lib")
    info = r / "var/lib/dpkg/info"
    info.mkdir(parents=True)
    (r / "etc").mkdir()
    (r / "etc/ld.so.conf").write_text("/lib/x\n")
    (r / "var/lib/dpkg/status").write_text(
        "Package: libfoo1\nStatus: install ok installed\nArchitecture: amd64\nSource: foo-src (1.2)\nVersion: 1.2-1\n\n"
        "Package: libfoo-dev\nStatus: install ok installed\nArchitecture: amd64\nSource: other\nVersion: 1.2-1\n")
    (info / "libfoo1.list").write_text("/lib/x/libfoo.so.1.2\n")
    (info / "libfoo-dev.list").write_text("/lib/x/libfoo.so.1\n")                    # owns the link only
    return r


def test_provider(root):
    with open_source(f"dir:{root}") as res:
        k = Linker(res)
        assert k.provider("/usr/bin/app", "foo-src") == "libfoo.so.1"
        assert k.provider("/usr/bin/app", "foo") is None and k.provider("/usr/bin/app", "other") is None
        assert k.provider("/usr/bin/app", "pcre2", ("libpcre2-",)) == "libpcre2-8.so.0"
        assert k.provider("/usr/bin/alone", "foo-src") is None and k.provider("/etc/ld.so.conf", "foo-src") is None
        # its own copy next to it comes first and belongs to no package: nothing is known, nothing is said
        assert k.provider("/opt/own/app", "foo-src") is None
        assert {x["soname"]: x["file"] for x in k.needed("/opt/own/app")}["libfoo.so.1"] == "/opt/own/lib/libfoo.so.1"


def comp(path, name, role):
    return {"type": "library", "name": name, "evidence": {"identity": [{"methods": [{"value": "w"}]}], "occurrences": [{"location": path}]},
            "properties": [{"name": "devsecops:origin", "value": "binsbom-presence"}] + ([{"name": OP.P_ROLE, "value": role}] if role else [])}


def loads(c):
    return next((x["value"] for x in c["properties"] if x["name"] == "devsecops:also_loads"), None)


def test_open_world_notes_contains_names_and_keeps_every_name(root):
    comps = [comp("/usr/bin/app", "foo-src", "contains"), comp("/usr/bin/app", "foo-src", "built-from"), comp("/usr/bin/app", "foo-src", None),
             comp("/usr/bin/alone", "foo-src", "contains"), comp("/usr/bin/app", "bar", "contains")]
    got = OP.note_linked({"source": f"dir:{root}", "components": comps})["components"]
    assert [loads(c) for c in got] == ["libfoo.so.1", None, None, None, None]
    doc = merge({"components": []}, {"components": []}, openworld={"components": got[:1]})[0]
    assert loads(doc["components"][0]) == "libfoo.so.1"


def test_fingerprint_step_notes_only_string_matches(root, monkeypatch):
    for method, noted in (("string", ["/opt/own/app", "/usr/bin/app"]), ("fingerprint", []), ("data", [])):
        monkeypatch.setattr(presence, "identify_bytes", lambda data, entries, m=method: [Identification("pcre2", ["1"], m)])
        r = presence.scan(f"dir:{root}", [])
        assert [f.path for f in r["report"] if loads(presence.component(f)) == "libpcre2-8.so.0"] == noted
        assert len(r["report"]) + len(r["suppressed"]) == 6
