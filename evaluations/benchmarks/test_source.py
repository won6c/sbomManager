"""Tar sources: member names and hard links come from the image, so they are untrusted."""
import io
import tarfile

import pytest

from binsbom.source import open_source


def make_tar(path, members):
    """members: (name, bytes) for a file, (name, "h", target) for a hard link, (name, "s", target) for a symlink"""
    with tarfile.open(path, "w") as t:
        for m in members:
            ti = tarfile.TarInfo(m[0])
            if len(m) == 2:
                ti.size = len(m[1])
                t.addfile(ti, io.BytesIO(m[1]))
            else:
                ti.type = tarfile.LNKTYPE if m[1] == "h" else tarfile.SYMTYPE
                ti.linkname = m[2]
                t.addfile(ti)
    return f"tar:{path}"


@pytest.mark.parametrize("name, inside", [
    ("usr/bin/a", "/usr/bin/a"), ("./usr/bin/a", "/usr/bin/a"), ("/usr/bin/a", "/usr/bin/a"),
    (".hidden", "/.hidden"), ("./.config/x", "/.config/x"), ("..data/x", "/..data/x"),
    ("foo/../../etc/passwd", "/etc/passwd"), ("../../etc/evil", "/etc/evil"), ("a//b/./c", "/a/b/c"),
])
def test_member_name_becomes_a_clean_path_below_root(tmp_path, name, inside):
    with open_source(make_tar(tmp_path / "t.tar", [(name, b"x")])) as res:
        assert [f.location.path for f in res] == [inside]
        assert res.by_path(inside).read() == b"x"


def test_hard_link_reads_its_target_and_has_its_size(tmp_path):
    spec = make_tar(tmp_path / "t.tar", [("a", b"data"), ("b", "h", "a")])
    with open_source(spec, hardlinks=True) as res:
        assert res.by_path("/b").read() == b"data" and res.by_path("/b").size == 4
    with open_source(spec) as res:
        assert res.by_path("/b") is None


def test_hard_links_without_file_content_are_left_out(tmp_path):
    spec = make_tar(tmp_path / "t.tar", [("a", b"data"), ("dangling", "h", "nowhere"), ("self", "h", "self"),
                                         ("loop", "s", "loop"), ("toloop", "h", "loop")])
    with open_source(spec, hardlinks=True) as res:
        assert [f.location.path for f in res] == ["/a"]


def test_leaving_the_context_closes_the_archive(tmp_path):
    with open_source(make_tar(tmp_path / "t.tar", [("a", b"data")])) as res:
        f = res.by_path("/a")
    with pytest.raises(OSError):
        f.read()
