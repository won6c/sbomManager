"""CycloneDX and PURL helpers shared by the steps. Standard library only (the report job
runs in a bare Python)."""
from __future__ import annotations

import re
from urllib.parse import unquote

SKIP_TYPES = ("file", "operating-system")


def prop(c: dict, name: str) -> str | None:
    """Value of the first property called name, or None."""
    return next((p.get("value") for p in c.get("properties", []) if p.get("name") == name), None)


def walk(comps: list[dict], skip_types: tuple[str, ...] = ()):
    """Every component, nested ones included (CycloneDX allows components inside components)."""
    stack = list(comps)
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))
        if c.get("type") not in skip_types:
            yield c


def locations(c: dict) -> set[str]:
    """Paths Syft (or binsbom) recorded for a component."""
    out = {o.get("location") for o in c.get("evidence", {}).get("occurrences", []) if o.get("location")}
    out |= {p["value"] for p in c.get("properties", [])
            if p.get("name", "").startswith("syft:location:") and p["name"].endswith(":path")}
    return out


def purl_type(purl: str | None) -> str | None:
    """'deb' for pkg:deb/debian/zlib@...; None when it is not a PURL."""
    return purl.split(":", 1)[1].split("/", 1)[0].lower() if purl and purl.startswith("pkg:") else None


def purl_qualifiers(purl: str | None) -> dict[str, str]:
    if not purl or "?" not in purl:
        return {}
    q = purl.split("?", 1)[1].split("#", 1)[0]
    return {unquote(k): unquote(v) for k, _, v in (kv.partition("=") for kv in q.split("&") if kv)}


def purl_distro(purl: str | None) -> str | None:
    """Distro name from the distro= qualifier without its version: 'debian' for debian-12.15."""
    if not purl or "distro=" not in purl:
        return None
    d = unquote(purl.split("distro=", 1)[1].split("&", 1)[0]).lower()
    return re.split(r"[-:@]?\d", d, maxsplit=1)[0].rstrip("-") or d
