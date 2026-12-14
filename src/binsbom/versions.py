"""Dotted version comparison and NVD-style range checks."""
from __future__ import annotations


def key(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("."))


def in_range(v: str, r: dict) -> bool:
    k = key(v)
    if "start_including" in r and k < key(r["start_including"]):
        return False
    if "end_excluding" in r and k >= key(r["end_excluding"]):
        return False
    if "end_including" in r and k > key(r["end_including"]):
        return False
    return True


def in_ranges(v: str, ranges: list[dict]) -> bool:
    return any(in_range(v, r) for r in ranges)
