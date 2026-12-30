"""Copy the MAP draft schemas and conformance fixtures from the map repo into schema/ and record the commit and
hashes in schema/PINNED.json.

    python tools/pin_schema.py [../map]

The SDK validates what it writes against these copies, and tests/test_schema_pin.py fails if a copy
drifts from PINNED.json. Re-run this after the spec changes, then fix whatever the tests report.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ["record.schema.json", "mandate.schema.json", "extensions/attribution.schema.json"]
VERSION = "0.2"  # the MAP version pinned: map's schemas/VERSION and fixtures/VERSION


def main(spec_dir: str | None = None) -> None:
    if spec_dir is None:  # ../map, or the older local folder name ../map-spec
        spec_dir = next((d for d in ("../map", "../map-spec") if (ROOT / d / "SPEC.md").is_file()), "../map")
    spec = (ROOT / spec_dir).resolve()
    src = spec / "schemas" / VERSION
    commit = subprocess.run(["git", "-C", str(spec), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(spec), "status", "--porcelain", "schemas/draft"], capture_output=True, text=True).stdout.strip()
    if dirty:
        sys.exit(f"the map repo has uncommitted schema changes; commit them first:\n{dirty}")
    out = ROOT / "schema" / VERSION
    if out.exists():
        shutil.rmtree(out)
    pinned = {"source": f"map schemas/{VERSION}", "commit": commit, "files": {}}
    for name in FILES:
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src / name, out / name)
        pinned["files"][name] = "sha256:" + hashlib.sha256((out / name).read_bytes()).hexdigest()
    fx_src, fx_out = spec / "fixtures" / VERSION, ROOT / "schema" / "fixtures" / VERSION
    if fx_out.exists():
        shutil.rmtree(fx_out)
    shutil.copytree(fx_src, fx_out)
    pinned["fixtures"] = tree_digest(fx_out)
    (ROOT / "schema" / "PINNED.json").write_text(json.dumps(pinned, indent=2) + "\n")
    print(f"pinned {len(FILES)} schemas and {sum(1 for f in fx_out.rglob('*') if f.is_file())} fixtures at map {commit[:7]}")


def tree_digest(root: Path) -> str:
    """One hash over every file under root: relative path and content, in path order."""
    h = hashlib.sha256()
    for f in sorted(x for x in root.rglob("*") if x.is_file()):
        h.update(f.relative_to(root).as_posix().encode() + b"\0" + hashlib.sha256(f.read_bytes()).digest())
    return "sha256:" + h.hexdigest()


if __name__ == "__main__":
    main(*sys.argv[1:])
