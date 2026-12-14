"""
Offline regression tests for scoring and identification bugs found on 2026-12-14.

Each test reproduces one defect that was visible in earlier scan screenshots
(e.g. a Critical CVE scored as "Impact 2, Low", python http.server mapped to
Apache httpd, sshd resolved to a non-existent CPE). No network access is used.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

from core.models import BinaryAsset, DaemonAsset, PrivilegeLevel, Vulnerability, Component
from core.risk_engine import RiskScoringEngine
from core.storage import CVEStorage


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def _nvd_item(cve_id, score, severity, cpe_matches):
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": f"{cve_id} description"}],
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": score, "baseSeverity": severity}}
                ]
            },
            "configurations": [
                {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": cpe_matches}]}
            ],
        }
    }


PG = "cpe:2.3:a:postgresql:postgresql:9.6.0:*:*:*:*:*:*:*"

NVD_PAYLOAD = {
    "vulnerabilities": [
        # The PostgreSQL server itself is vulnerable.
        _nvd_item("CVE-2018-1115", 9.1, "CRITICAL", [
            {"vulnerable": True, "criteria": "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"},
        ]),
        # A different product (ocaml bindings) that merely runs on PostgreSQL.
        _nvd_item("CVE-2009-2943", 7.5, "HIGH", [
            {"vulnerable": True, "criteria": "cpe:2.3:a:ocaml:postgresql-ocaml:1.5.4:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"},
        ]),
    ]
}


@pytest.fixture
def nvd_provider(tmp_path, monkeypatch):
    from plugins.intelligence.nvd_cve_provider import NvdCveProviderPlugin

    provider = NvdCveProviderPlugin(api_key="test")
    provider.storage = CVEStorage(db_path=str(tmp_path / "cache.db"))
    provider.request_delay = 0
    calls = []

    def fake_get(url, params=None, headers=None, timeout=None):
        calls.append(params or {})
        return _FakeResponse(NVD_PAYLOAD)

    monkeypatch.setattr(provider.session, "get", fake_get)
    provider._calls = calls
    return provider


# ---------------------------------------------------------------------------
# A. scoring
# ---------------------------------------------------------------------------

def test_nvd_provider_keeps_cvss_base_score(nvd_provider):
    vulns = nvd_provider.execute(Component(name="postgresql", version="9.6.0", cpe=PG))
    by_id = {v.cve_id: v for v in vulns}
    assert by_id["CVE-2018-1115"].cvss_score == 9.1


def test_nvd_provider_drops_platform_only_matches(nvd_provider):
    vulns = nvd_provider.execute(Component(name="postgresql", version="9.6.0", cpe=PG))
    ids = {v.cve_id for v in vulns}
    assert "CVE-2018-1115" in ids
    assert "CVE-2009-2943" not in ids  # postgresql is only the platform there


def test_nvd_provider_asks_nvd_for_vulnerable_matches_only(nvd_provider):
    nvd_provider.execute(Component(name="postgresql", version="9.6.0", cpe=PG))
    assert "isVulnerable" in nvd_provider._calls[0]


def test_osv_cvss_vector_is_converted_to_a_score():
    from plugins.packages.osv import OSVCVEProvider

    mapped = OSVCVEProvider()._map_osv_to_model([{
        "id": "GHSA-test",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    }])
    assert mapped[0]["cvss_score"] == 9.8
    assert mapped[0]["severity"] == "CRITICAL"


def _binary(mitigations):
    return BinaryAsset(
        path="/bin/x", sha256="0", permissions="-rwxr-xr-x",
        is_setuid=False, is_setgid=False, mitigations=mitigations,
        privilege_level=PrivilegeLevel.USER,
        vulnerabilities=[Vulnerability(cve_id="CVE-X", severity="HIGH", cvss_score=8.0, description="d")],
    )


def test_risk_engine_reads_mitigations_in_probe_format():
    engine = RiskScoringEngine()
    # Exactly the dict shape produced by BinaryProbePlugin._analyze_elf
    hardened = engine.analyze_asset(_binary({"nx": True, "pie": True, "relro": "full"}))
    weak = engine.analyze_asset(_binary({"nx": False, "pie": False, "relro": "none"}))
    assert weak.feasibility > hardened.feasibility


def test_risk_engine_uses_severity_when_score_missing():
    engine = RiskScoringEngine()
    asset = DaemonAsset(
        port=5432, protocol="TCP", address="127.0.0.1", exposure="Internal",
        pid=None, binary_path="/usr/bin/postgres", user="postgres",
        vulnerabilities=[Vulnerability(cve_id="CVE-X", severity="CRITICAL", description="d")],
    )
    result = engine.analyze_asset(asset)
    assert result.impact == engine.IMPACT_MATRIX[PrivilegeLevel.USER]["CRITICAL"]


# ---------------------------------------------------------------------------
# A-4. RELRO / NX detection on real ELF files
# ---------------------------------------------------------------------------

needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc not available")


def _build(tmp_path, name, *ldflags):
    src = tmp_path / "m.c"
    src.write_text("int main(void){return 0;}\n")
    out = tmp_path / name
    subprocess.run(["gcc", str(src), "-o", str(out), *ldflags], check=True, capture_output=True)
    return out


@needs_gcc
@pytest.mark.parametrize("flags,expected", [
    (("-Wl,-z,relro,-z,now",), "full"),
    (("-Wl,-z,relro,-z,lazy",), "partial"),
    (("-Wl,-z,norelro",), "none"),
])
def test_binary_probe_relro(tmp_path, flags, expected):
    from plugins.binaries.probe import BinaryProbePlugin

    binary = _build(tmp_path, "relro_" + expected, *flags)
    assert BinaryProbePlugin()._analyze_elf(Path(binary))["relro"] == expected


@needs_gcc
@pytest.mark.parametrize("flags,expected", [(("-fPIE", "-pie"), True), (("-fno-PIE", "-no-pie"), False)])
def test_binary_probe_pie(tmp_path, flags, expected):
    from plugins.binaries.probe import BinaryProbePlugin

    binary = _build(tmp_path, f"pie_{expected}", *flags)
    assert BinaryProbePlugin()._analyze_elf(Path(binary))["pie"] is expected


@needs_gcc
def test_binary_probe_executable_stack_means_no_nx(tmp_path):
    from plugins.binaries.probe import BinaryProbePlugin

    binary = _build(tmp_path, "execstack", "-z", "execstack")
    assert BinaryProbePlugin()._analyze_elf(Path(binary))["nx"] is False


# ---------------------------------------------------------------------------
# B. CPE identification
# ---------------------------------------------------------------------------

# Entries that exist in the real NVD CPE dictionary (checked 2026-12-14).
# OpenSSH is stored as version "8.9" + update "p1", not "8.9p1".
FAKE_CPE_DICTIONARY = {
    "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*",
    "cpe:2.3:a:mariadb:mariadb:10.6.23:*:*:*:*:*:*:*",
    "cpe:2.3:a:postgresql:postgresql:9.6.0:*:*:*:*:*:*:*",
}


@pytest.fixture
def resolver(tmp_path, monkeypatch):
    from plugins.intelligence.cpe_resolver import CPEResolverPlugin

    r = CPEResolverPlugin()
    r.storage = CVEStorage(db_path=str(tmp_path / "cpe.db"))
    monkeypatch.setattr(r, "_cpe_exists", lambda cpe: cpe in FAKE_CPE_DICTIONARY, raising=False)
    return r


def test_python_http_server_is_not_apache(resolver):
    comp = resolver.execute(Component(name="http-alt", version="3.10.12"))
    assert comp.cpe is None or ":apache:http_server:" not in comp.cpe


def test_unknown_product_gets_no_synthetic_cpe(resolver):
    comp = resolver.execute(Component(name="some-unknown-app", version="1.2.3"))
    assert comp.cpe is None


def test_openssh_banner_resolves_to_openbsd_openssh(resolver):
    comp = resolver.execute(Component(name="OpenSSH", version="8.9p1"))
    assert comp.cpe == "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"


def test_systemd_description_of_sshd_resolves(resolver):
    # The old scan showed this description turned into a made-up CPE with 0 CVEs.
    comp = resolver.execute(Component(name="OpenBSD Secure Shell server", version="1:8.9p1-3ubuntu0.10"))
    assert comp.cpe == "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"


def test_known_product_missing_from_dictionary_is_unresolved(resolver):
    comp = resolver.execute(Component(name="postgresql", version="99.0.0"))
    assert comp.cpe is None


def test_mariadb_behind_mysql_banner_resolves_to_mariadb(resolver):
    comp = resolver.execute(Component(name="MySQL", version="5.5.5-10.6.23-MariaDB-0ubuntu0.22.04.1"))
    assert comp.cpe == "cpe:2.3:a:mariadb:mariadb:10.6.23:*:*:*:*:*:*:*"


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None),
    ("not a vector", None),
])
def test_cvss_v3_base_score(vector, score):
    from core.cvss import base_score_from_vector

    assert base_score_from_vector(vector) == score
