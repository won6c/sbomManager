"""File input/output used by every CLI: closes its files, and caps what a render step reads."""
from __future__ import annotations

import json
import os


def read_json(path: str, max_bytes: int | None = None):
    if max_bytes is not None and os.path.getsize(path) > max_bytes:
        raise ValueError(f"{path}: larger than {max_bytes} bytes")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path: str, obj) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)


def write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


RENDER_MAX_BYTES = 20 * 1024 * 1024     # a PR-produced JSON larger than this is not rendered


def render(json_path: str, md_path: str, markdown, what: str) -> int:
    """Trusted re-rendering of a (possibly PR-produced) result file: anything missing, too large,
    malformed or not an object is reported as such and nothing from it is rendered."""
    try:
        res = read_json(json_path, RENDER_MAX_BYTES)
        if not isinstance(res, dict):
            raise ValueError("not an object")
        text = markdown(res)
    except Exception:
        text = f"_{what} missing, too large or malformed; not rendered_\n"
    write_text(md_path, text)
    return 0
