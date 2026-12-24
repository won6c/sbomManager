"""The Django dashboard: what it imports, what it says when a step did not run, reviews, and untrusted strings."""
import json
import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("django")
DASH = Path(__file__).resolve().parents[2] / "dashboard"
EVIL = "<script>alert(1)</script>"


@pytest.fixture(scope="module")
def dj(tmp_path_factory):
    os.environ["SBOM_DASHBOARD_DATA"] = str(tmp_path_factory.mktemp("data"))
    os.environ["DJANGO_SETTINGS_MODULE"] = "settings"
    sys.path.insert(0, str(DASH))
    import django
    from django.test.utils import setup_test_environment
    django.setup()
    setup_test_environment()
    from django.core.management import call_command
    call_command("migrate", verbosity=0)
    from django.contrib.auth.models import User
    User.objects.create_user("me", password="pw")
    yield call_command
    sys.path.remove(str(DASH))


@pytest.fixture
def client(dj):
    from django.test import Client
    from scans.models import Review, Scan
    Scan.objects.all().delete()
    Review.objects.all().delete()
    c = Client(enforce_csrf_checks=False)
    assert c.login(username="me", password="pw")
    return c


def write(folder: Path, when: int, **docs):
    folder.mkdir(parents=True, exist_ok=True)
    for name, doc in docs.items():
        f = folder / {"artifact": "artifact.cdx.json"}.get(name, f"{name}.json")
        f.write_text(doc if isinstance(doc, str) else json.dumps(doc))
        os.utime(f, (when, when))
    return folder


def vuln(cve, version="1", severity="High"):
    return {"id": cve, "severity": severity, "package": "glibc", "version": version, "fixed_in": ["2"]}


def named(name, sha="aa"):
    ps = {"origin": "binsbom-presence", "match_method": "open-world", "file_sha256": sha, "openworld_role": "built-from",
          "openworld_share": "0.737", "openworld_matched": "757", "openworld_evidence_sample": f"--cacert | {EVIL}"}
    return {"type": "library", "name": name, "evidence": {"occurrences": [{"location": "/bin/x"}]},
            "properties": [{"name": f"devsecops:{k}", "value": v} for k, v in ps.items()]}


def gate(*block):
    return {"pass": not block, "block": list(block), "warn": [], "ignored": [], "coverage": {"matched": {"count": 3, "items": []}}}


def scan_id():
    from scans.models import Scan
    return Scan.objects.first().pk


def test_login_is_required_and_no_script_may_run(dj, client):
    from django.test import Client
    for url in ("/", "/scan/1/"):
        r = Client().get(url)
        assert r.status_code == 302 and r["Location"].startswith("/login/")
    assert Client().post("/scan/1/review/").status_code == 302
    r = client.get("/")
    assert "script-src" not in r["Content-Security-Policy"] and r["Content-Security-Policy"].startswith("default-src 'none'")
    assert client.get("/", headers={"host": "evil.example"}).status_code == 400
    assert Client().get("/style.css").status_code == 200


def test_untrusted_strings_are_text(dj, client, tmp_path):
    write(tmp_path / "s", 1000, artifact={"components": [named(EVIL)]}, gate=gate(vuln(EVIL)),
          openworld={"source": "x", "params": {}, "components": [], "abstained": [{"path": EVIL, "reason": EVIL}]},
          drift={"review": 1, "entries": [{"class": EVIL, "identity": EVIL, "versions": [EVIL], "locations": [EVIL]}]})
    dj("import_scans", str(tmp_path / "s"), "--target", EVIL)
    for tab in ("vuln", "name", "unknown", "drift", "all"):
        html = client.get(f"/scan/{scan_id()}/", {"tab": tab}).content.decode()
        assert "<script" not in html and "&lt;script&gt;" in html
        assert "<script" not in client.get(f"/scan/{scan_id()}/", {"tab": tab, "q": EVIL}).content.decode()
    assert "<script" not in client.get("/").content.decode()


def test_a_step_that_did_not_run_is_not_zero(dj, client, tmp_path):
    write(tmp_path / "all" / "partial", 1000, artifact={"components": [named("curl")]}, gate="{broken")
    (tmp_path / "all" / "other").mkdir()                                # not a scan
    dj("import_scans", str(tmp_path / "all"))
    assert client.get("/").context["scans"][0]["open"] == [None, 1, None, None]
    assert "실행 안 함" in client.get("/").content.decode()
    page = client.get(f"/scan/{scan_id()}/").content.decode()
    assert "gate.json 파일을 읽지 못했습니다" in page and "문제가 없다는 뜻이 아닙니다" in page


def test_one_names_file_is_a_scan_and_packaged_files_are_not_unknown(dj, client, tmp_path):
    write(tmp_path, 1000, o={"source": "file:/usr/bin/curl", "params": {}, "components": [named("curl")], "packaged": [{}],
                             "abstained": [{"path": "/a", "reason": "no-proposal"}, {"path": "/b", "reason": "no-proposal", "package": "deb:b 1"}]})
    dj("import_scans", str(tmp_path / "o.json"), "--target", "curl")
    r = client.get(f"/scan/{scan_id()}/", {"tab": "name"})
    assert "73.7%" in r.content.decode() and "이걸로 만들어짐" in r.content.decode()
    r = client.get(f"/scan/{scan_id()}/", {"tab": "unknown"})
    assert [x["path"] for x in r.context["page"]] == ["/a"] and r.context["data"]["names"]["in_packages"] == 2


def test_reviews_hold_for_the_same_finding_only(dj, client, tmp_path):
    from scans.models import Review
    d = tmp_path / "app"
    dj("import_scans", str(write(d, 1000, gate=gate(vuln("CVE-1"), vuln("CVE-2")), artifact={"components": [named("curl")]})))
    first = scan_id()
    rows = {r["id"]: r["key"] for r in client.get(f"/scan/{first}/").context["page"]}
    r = client.post(f"/scan/{first}/review/", {"key": rows["CVE-1"], "status": "ok", "note": "쓰지 않음", "until": "2999-01-01", "tab": "vuln"})
    assert r.status_code == 302 and r["Location"] == f"/scan/{first}/?tab=vuln#{rows['CVE-1']}"
    key = client.get(f"/scan/{first}/", {"tab": "name"}).context["page"][0]["key"]
    client.post(f"/scan/{first}/review/", {"key": key, "status": "fp", "note": "n", "until": "2999-01-01"})
    for bad in ({"key": "0" * 64, "status": "ok"}, {"key": rows["CVE-2"], "status": "nope"}):
        assert client.post(f"/scan/{first}/review/", bad).status_code == 404
    assert client.get(f"/scan/{first}/review/").status_code == 405 and Review.objects.count() == 2
    assert [x["id"] for x in client.get(f"/scan/{first}/", {"open": 1}).context["page"]] == ["CVE-2"]
    # next scan: CVE-1 unchanged, CVE-2 fixed, CVE-1 also in another version; the file's bytes changed
    dj("import_scans", str(write(d, 2000, gate=gate(vuln("CVE-1"), vuln("CVE-1", "3")), artifact={"components": [named("curl", "bb")]})))
    r = client.get(f"/scan/{scan_id()}/")
    assert {(x["version"], x["open"], x["new"]) for x in r.context["page"]} == {("1", False, False), ("3", True, True)}
    assert (r.context["new"], r.context["gone"]) == (1, 1) and r.context["blocked"] == 2       # a review changes no verdict
    assert client.get(f"/scan/{scan_id()}/", {"tab": "name"}).context["page"][0]["reviews"] == []
    assert len(client.get("/").context["scans"]) == 1 and client.get("/").context["scans"][0]["count"] == 2


def test_reviews_need_a_csrf_token(dj, client):
    from django.test import Client
    c = Client(enforce_csrf_checks=True)
    assert c.login(username="me", password="pw")
    assert c.post("/scan/1/review/", {"key": "x", "status": "ok"}).status_code == 403


def test_closing_needs_a_reason_and_an_end_and_keeps_history(dj, client, tmp_path):
    from datetime import date, timedelta
    from scans.models import Review
    dj("import_scans", str(write(tmp_path / "app", 1000, gate=gate(vuln("CVE-1")))))
    url, key = f"/scan/{scan_id()}/", client.get(f"/scan/{scan_id()}/").context["page"][0]["key"]
    yesterday = str(date.today() - timedelta(days=1))
    for bad in ({"note": "", "until": "2999-01-01"}, {"note": "n", "until": ""}, {"note": "n", "until": yesterday}):
        r = client.post(url + "review/", {"key": key, "status": "ok", **bad})
        assert "need=" in r["Location"] and "저장하지 않았습니다" in client.get(r["Location"]).content.decode()
    assert Review.objects.count() == 0
    client.post(url + "review/", {"key": key, "status": "act"})                     # keeping it open needs neither
    client.post(url + "review/", {"key": key, "status": "ok", "note": "why", "until": str(date.today())})
    row = client.get(url).context["page"][0]
    assert [(v.status, v.user.username) for v in row["reviews"]] == [("ok", "me"), ("act", "me")] and not row["open"]
    Review.objects.filter(status="ok").update(until=yesterday)
    assert client.get(url).context["page"][0]["open"] and "기한이" in client.get(url).content.decode()


def test_scores_come_from_the_scanner_output(dj, client, tmp_path):
    cvss = lambda version, score, kind="Secondary": {"version": version, "type": kind, "vector": "V", "metrics": {"baseScore": score}}   # noqa: E731,E501
    match = lambda i, own, related=(), **kw: {                                       # noqa: E731
        "vulnerability": {"id": i, "cvss": own, **kw}, "artifact": {"name": "glibc", "version": "1"},
        "relatedVulnerabilities": [{"id": "CVE-9", "cvss": list(related), "epss": [{"epss": 0.5}], "description": EVIL}]}
    grype = {"matches": [match("A", [cvss("4.0", 9), cvss("3.1", 7), cvss("3.1", 8, "Primary")], dataSource="javascript:alert(1)"),
                         match("B", [], [cvss("3.1", 5)], knownExploited=[{}], dataSource="https://x.example/B"),
                         match("C", [cvss("4.0", 2)], [cvss("3.1", 9)])]}
    write(tmp_path / "app", 1000, gate=gate(vuln("A"), vuln("B"), vuln("C"), vuln("D")), grype=grype)
    dj("import_scans", str(tmp_path / "app"))
    r = client.get("/")
    assert [(x["id"], (x.get("cvss") or {}).get("score")) for x in r.context["first"]] == [("B", 5), ("A", 8), ("C", 2), ("D", None)]
    assert r.context["kev"] == 1 and dict(r.context["severities"])["High"] == 4
    html = r.content.decode() + client.get(f"/scan/{scan_id()}/").content.decode()
    assert "javascript:" not in html and 'href="https://x.example/B"' in html and "<script" not in html
    assert "실제 악용됨" in html and "50.0%" in html


def test_the_overview_counts_a_vulnerability_once_per_target(dj, client, tmp_path):
    same = [{**vuln("CVE-1"), "package": p} for p in ("a-bin", "a-data", "a-doc")]
    dj("import_scans", str(write(tmp_path / "one", 1000, gate=gate(*same))), str(write(tmp_path / "two", 1000, gate=gate(vuln("CVE-1")))))
    r = client.get("/")
    assert dict(r.context["severities"])["High"] == 2 and sorted(x["others"] for x in r.context["first"]) == [0, 2]
    assert "외 2개" in r.content.decode()


def test_a_name_says_that_the_file_also_loads_the_library(dj, client, tmp_path):
    c = named("icu")
    c["properties"] += [{"name": "devsecops:also_loads", "value": "libicuuc.so.72"}]
    s = named("pcre2", "bb")
    s["properties"] = [{"name": "devsecops:origin", "value": "binsbom-presence"}, {"name": "devsecops:match_method", "value": "string"}]
    dj("import_scans", str(write(tmp_path / "app", 1000, artifact={"components": [c, s]})))
    html = client.get(f"/scan/{scan_id()}/?tab=name").content.decode()
    assert "외부의 libicuuc.so.72도 불러 씀" in html and "버전 문자열만 있음" in html and html.count("불러 씀") == 1
