import os
import re
import time
import logging
from typing import Optional, Dict, List, Tuple

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry
from dotenv import load_dotenv

from core.models import Component
from core.storage import CVEStorage

load_dotenv()
logger = logging.getLogger(__name__)


# Product names as they appear in nmap banners, systemd unit descriptions and
# binary names, mapped to NVD vendor:product candidates (most likely first).
# Port/service names such as "http", "http-alt" or "ssh" are deliberately NOT
# listed: a port name says what protocol is spoken, not which software
# speaks it ("http-alt" was python's http.server, not Apache).
_KNOWN_PRODUCTS: List[Tuple[Tuple[str, ...], List[Tuple[str, str]]]] = [
    (("openssh", "sshd", "openbsd secure shell server"), [("openbsd", "openssh")]),
    (("mariadb", "mariadbd"), [("mariadb", "mariadb")]),
    (("mysql", "mysqld"), [("oracle", "mysql"), ("mysql", "mysql")]),
    (("postgresql", "postgres", "postgresql db", "postgresql rdbms"), [("postgresql", "postgresql")]),
    (("openssl",), [("openssl", "openssl")]),
    (("zlib",), [("zlib", "zlib"), ("gnu", "zlib")]),
    (("nginx",), [("f5", "nginx"), ("nginx", "nginx")]),
    (("apache httpd", "httpd", "apache2"), [("apache", "http_server")]),
    (("redis", "redis-server"), [("redis", "redis")]),
    (("isc bind", "bind", "named"), [("isc", "bind")]),
    (("vsftpd",), [("beasts", "vsftpd")]),
    (("curl", "libcurl"), [("haxx", "curl"), ("haxx", "libcurl")]),
    (("busybox",), [("busybox", "busybox")]),
    (("cups", "cupsd"), [("openprinting", "cups"), ("apple", "cups")]),
    (("dnsmasq",), [("thekelleys", "dnsmasq")]),
    (("lighttpd",), [("lighttpd", "lighttpd")]),
    (("mbedtls", "mbed tls"), [("arm", "mbed_tls"), ("trustedfirmware", "mbed_tls")]),
]

_ALIASES: Dict[str, List[Tuple[str, str]]] = {
    alias: candidates for aliases, candidates in _KNOWN_PRODUCTS for alias in aliases
}

# "5.5.5-10.6.23-MariaDB-..." : MariaDB reports a fake MySQL 5.5.5 prefix.
_MARIADB_VERSION = re.compile(r"(?:5\.5\.5-)?(\d+\.\d+\.\d+)-MariaDB", re.IGNORECASE)
# "1.2.3p1" / "8.9p1": NVD stores the trailing part in the CPE "update" field.
_VERSION_WITH_UPDATE = re.compile(r"^(\d+(?:\.\d+)*)([a-z]+\d*)$", re.IGNORECASE)


def _normalize_name(name: str) -> str:
    return re.sub(r"\s+", " ", name.strip().rstrip("?").lower())


def _normalize_version(version: str) -> str:
    """Strip a Debian-style epoch and distro revision: '1:8.9p1-3ubuntu0.10' -> '8.9p1'."""
    v = version.strip()
    v = re.sub(r"^\d+:", "", v)
    v = re.sub(r"-[^-]*(ubuntu|deb|build|el\d|fc\d)[^-]*$", "", v)
    return v


def _cpe(vendor: str, product: str, version: str, update: str = "*") -> str:
    return f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"


class CPEResolverPlugin:
    """
    Resolves a product name and version to a CPE that exists in the
    official NVD CPE dictionary.

    Returns no CPE when the product is unknown, instead of inventing one: an
    invented CPE either matches nothing (silent false negative) or matches
    the wrong product (false positive).
    """
    NVD_CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
    CACHE_PREFIX = "v2|"  # bump when resolution rules change

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("NVD_API_KEY")
        self.storage = CVEStorage()
        self.session = requests.Session()
        retries = Retry(total=3, backoff_factor=2,
                        status_forcelist=[429, 500, 502, 503, 504],
                        allowed_methods=["GET"])
        self.session.mount("https://", HTTPAdapter(max_retries=retries))
        # NVD allows 5 requests / 30 s without a key, 50 with one.
        self.request_delay = 0.65 if self.api_key else 6.1
        self._last_request = 0.0

    # ------------------------------------------------------------------ API

    def execute(self, component: Component) -> Component:
        if not component.version:
            return component

        cache_key_name = self.CACHE_PREFIX + component.name
        cached_cpe = self.storage.get_cpe(cache_key_name, component.version)
        if cached_cpe:
            component.cpe = cached_cpe
            return component

        cpe = self._resolve_cpe(component.name, component.version)
        if cpe:
            self.storage.set_cpe(cache_key_name, component.version, cpe)
        component.cpe = cpe
        return component

    # ------------------------------------------------------------- internals

    def _identify(self, name: str, version: str) -> Tuple[List[Tuple[str, str]], str]:
        """Return (vendor:product candidates, upstream version)."""
        mariadb = _MARIADB_VERSION.search(version)
        if mariadb:
            return _ALIASES["mariadb"], mariadb.group(1)
        return _ALIASES.get(_normalize_name(name), []), _normalize_version(version)

    def _candidate_names(self, vendor: str, product: str, version: str) -> List[str]:
        names = [_cpe(vendor, product, version)]
        split = _VERSION_WITH_UPDATE.match(version)
        if split:
            names.append(_cpe(vendor, product, split.group(1), split.group(2).lower()))
        return names

    def _resolve_cpe(self, name: str, version: str) -> Optional[str]:
        candidates, upstream_version = self._identify(name, version)
        if not candidates:
            logger.info("No CPE mapping for %r; left unresolved", name)
            return None

        dictionary_reachable = True
        for vendor, product in candidates:
            for cpe_name in self._candidate_names(vendor, product, upstream_version):
                exists = self._cpe_exists(cpe_name)
                if exists:
                    return cpe_name
                if exists is None:
                    dictionary_reachable = False

        if not dictionary_reachable:
            # Offline: fall back to the curated first candidate rather than
            # dropping a known product. Flagged in the log as unverified.
            vendor, product = candidates[0]
            fallback = self._candidate_names(vendor, product, upstream_version)[-1]
            logger.warning("NVD CPE dictionary unreachable; using unverified %s", fallback)
            return fallback

        logger.info("%s %s not found in the NVD CPE dictionary", name, upstream_version)
        return None

    def _cpe_exists(self, cpe_name: str) -> Optional[bool]:
        """True/False from the NVD CPE dictionary, None if it could not be asked."""
        headers = {"apiKey": self.api_key} if self.api_key else {}
        wait = self.request_delay - (time.time() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.time()
        try:
            response = self.session.get(
                self.NVD_CPE_URL,
                params={"cpeMatchString": cpe_name.split(":*")[0]},
                headers=headers,
                timeout=15,
            )
            if response.status_code == 404:
                return False
            response.raise_for_status()
            return response.json().get("totalResults", 0) > 0
        except requests.exceptions.RequestException as e:
            logger.error("NVD CPE dictionary lookup failed for %s: %s", cpe_name, e)
            return None
