"""Score binsbom and Syft against the firmware rootfs ground truth.

  python compare_syft.py CORPUS_OUT --ours ours.cdx.json --syft syft.cdx.json [--out ROOTFS_RESULTS.md]

Both SBOMs are CycloneDX JSON. A truth row counts as found when a component
with that name and version is attributed to that path (Syft: the
syft:location:*:path property; binsbom: the enclosing file component or,
for package databases, the database path)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def _upstream(v: str | None) -> str | None:
    return v.rsplit("-r", 1)[0] if v and "-r" in v else v


def syft_found(doc):
    out = set()
    for c in doc.get("components", []):
        if c["type"] == "file":
            continue
        for p in c.get("properties", []):
            if p["name"].startswith("syft:location:") and p["name"].endswith(":path"):
                out.add((p["value"], c["name"], _upstream(c.get("version"))))
    return out


def ours_found(doc):
    out = set()
    for c in doc.get("components", []):
        if c["type"] == "file":
            for sub in c.get("components", []):
                out.add((c["name"], sub["name"], sub.get("version")))
        else:
            loc = c["evidence"]["occurrences"][0]["location"]
            out.add((loc, c["name"], _upstream(c.get("version"))))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus"); ap.add_argument("--ours", required=True); ap.add_argument("--syft", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    truth = json.loads((Path(a.corpus) / "rootfs.expected.json").read_text())
    ours, syft = json.load(open(a.ours)), json.load(open(a.syft))
    fo, fs = ours_found(ours), syft_found(syft)
    keys = {(t["path"], t["name"], t["version"]) for t in truth}
    lines = ["# Firmware rootfs: binsbom vs Syft", "",
             "Both tools' CycloneDX output scored against `rootfs.expected.json` "
             "(path + name + version must all match). Syft 1.57.2 runs in its official image.", "",
             "This rootfs favours binsbom: four of its five library binaries use releases that are "
             "in the fingerprint DB (only `/lib/libz.so.1`, zlib 1.3.2, is not). "
             "`/usr/bin/gzip-lite` (libdeflate) and `/usr/bin/xz` are negatives with no truth row. "
             "Unseen releases and toolchains are measured in RESULTS.md.", "",
             "| path | truth | how it is there | Syft 1.57.2 | binsbom |", "|---|---|---|---|---|"]
    for t in truth:
        k = (t["path"], t["name"], t["version"])
        lines.append(f"| `{t['path']}` | {t['name']} {t['version']} | {t['how']} | "
                     f"{'found' if k in fs else '**missed**'} | {'found' if k in fo else '**missed**'} |")
    extra_o, extra_s = sorted(fo - keys), sorted(fs - keys)
    lines += ["", f"**Found: Syft {len(keys & fs)}/{len(keys)}, binsbom {len(keys & fo)}/{len(keys)}.**", "",
              "Reported but not in the truth table (wrong version or not there): "
              f"Syft {len(extra_s)}{' ' + str(extra_s) if extra_s else ''}, binsbom {len(extra_o)}{' ' + str(extra_o) if extra_o else ''}.", ""]
    deps = lambda d: sum(len(x.get("dependsOn", [])) for x in d.get("dependencies", []))
    vex = [v for v in ours.get("vulnerabilities", [])]
    states = {}
    for v in vex:
        s = v["analysis"].get("justification") or v["analysis"]["state"]
        states[s] = states.get(s, 0) + 1
    lines += ["| | Syft | binsbom |", "|---|---|---|",
              f"| dependency edges | {deps(syft)} (apk: zlib → musl) | {deps(ours)} (ELF DT_NEEDED: zpipe → libz.so.1) |",
              f"| vulnerabilities with a VEX analysis | 0 (Syft does not match CVEs) | {len(vex)} {states} |"]
    text = "\n".join(lines) + "\n"
    if a.out:
        Path(a.out).write_text(text)
    print(text)


if __name__ == "__main__":
    main()
