"""Shared vocabulary, CycloneDX helpers and the CLI dispatcher (refactor of 2026-12-16)."""
import ast
import subprocess
import sys
from pathlib import Path

import pytest

from devsecops import cdx, gate, jsonio, labels as L
from devsecops.__main__ import STEPS, main as dispatch

SRC = Path(__file__).resolve().parents[2] / "src" / "devsecops"

# strings that decide what the gate does: they may be spelled out only in labels.py
DECISION_LITERALS = [L.P_ORIGIN, L.P_PROVENANCE, L.PROV_PACKAGE_METADATA, L.PROV_BINARY_HEURISTIC,
                     L.PROV_BUILD_RECORD, L.ORIGIN_PRESENCE, L.ORIGIN_BUILD_RECORD]


def _code_strings(path: Path) -> set[str]:
    """String constants in code, docstrings left out (they may name the values in prose)."""
    tree = ast.parse(path.read_text())
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef))
            and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
    return {n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs}


@pytest.mark.parametrize("lit", DECISION_LITERALS)
def test_decision_strings_live_only_in_labels(lit):
    hits = [p.name for p in SRC.glob("*.py") if p.name != "labels.py" and lit in _code_strings(p)]
    assert hits == [], f"{lit!r} spelled out in {hits}; import it from labels.py"


def test_gate_uses_the_shared_warn_list():
    assert gate.WARN_ONLY_PROVENANCE is L.WARN_ONLY_PROVENANCE
    assert L.PROV_PACKAGE_METADATA not in L.WARN_ONLY_PROVENANCE


def test_report_steps_import_without_third_party_packages():
    """The report job runs gate/drift/buildinfo render in a bare Python (no site-packages)."""
    code = "import devsecops.gate, devsecops.drift, devsecops.buildinfo, devsecops.__main__"
    r = subprocess.run([sys.executable, "-S", "-c", code], cwd=SRC.parent, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_walk_visits_nested_and_skips_types():
    comps = [{"name": "a", "type": "library", "components": [{"name": "b", "type": "file"},
                                                               {"name": "c", "type": "library"}]}]
    assert sorted(c["name"] for c in cdx.walk(comps)) == ["a", "b", "c"]
    assert sorted(c["name"] for c in cdx.walk(comps, cdx.SKIP_TYPES)) == ["a", "c"]


def test_purl_helpers():
    p = "pkg:deb/debian/bsdutils@1%3A2.38.1-5?arch=amd64&distro=debian-12.15&upstream=util-linux%402.38.1-5"
    assert cdx.purl_type(p) == "deb"
    assert cdx.purl_distro(p) == "debian"
    assert cdx.purl_qualifiers(p)["upstream"] == "util-linux@2.38.1-5"
    assert cdx.purl_type("not-a-purl") is None and cdx.purl_distro(None) is None
    assert cdx.purl_distro("pkg:apk/alpine/musl@1.2.5-r0?distro=alpine-3.20.3") == "alpine"


def test_prop_and_locations():
    c = {"properties": [{"name": "syft:location:0:path", "value": "/usr/bin/x"}, {"name": "k", "value": "v"}],
         "evidence": {"occurrences": [{"location": "/opt/y"}]}}
    assert cdx.prop(c, "k") == "v" and cdx.prop(c, "missing") is None
    assert cdx.locations(c) == {"/usr/bin/x", "/opt/y"}


def test_render_refuses_non_objects(tmp_path):
    j, m = tmp_path / "r.json", tmp_path / "r.md"
    j.write_text("[1, 2]")
    jsonio.render(str(j), str(m), lambda r: "rendered", "r.json")
    assert "not rendered" in m.read_text()
    j.write_text("{}")
    jsonio.render(str(j), str(m), lambda r: "rendered", "r.json")
    assert m.read_text() == "rendered"


def test_dispatcher(capsys):
    assert dispatch(["--help"]) == 0
    assert dispatch(["nope"]) == 2
    out = capsys.readouterr().out
    assert all(s in out for s in STEPS)
    with pytest.raises(SystemExit):
        dispatch(["gate", "--help"])
