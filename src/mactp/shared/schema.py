"""Validate MAP 0.2 records and mandates against the schemas pinned from map (schema/PINNED.json).

Needs ``jsonschema`` (extra ``mactp[schema]``). The SDK checks what it writes with these; the
conformance tests run the map repo's own fixtures against them.
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

KINDS = {"record": "record.schema.json", "mandate": "mandate.schema.json",
         "extensions.attribution": "extensions/attribution.schema.json"}


def schema_dir() -> Path:
    """The pinned schemas (MAP 0.2): inside the installed package, or schema/0.2 in a source checkout."""
    try:
        p = Path(str(resources.files("mactp") / "schema" / "0.2"))
        if p.is_dir():
            return p
    except (ModuleNotFoundError, FileNotFoundError):
        pass
    return Path(__file__).resolve().parents[3] / "schema" / "0.2"


@lru_cache(maxsize=None)
def _validator(kind: str):
    try:
        from jsonschema import Draft202012Validator, FormatChecker
        from referencing import Registry, Resource
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("schema validation needs jsonschema: pip install 'mactp[schema]'") from exc
    reg = Registry()
    for path in sorted(schema_dir().rglob("*.schema.json")):
        doc = json.loads(path.read_text("utf-8"))
        reg = reg.with_resource(doc["$id"], Resource.from_contents(doc))
    schema = json.loads((schema_dir() / KINDS[kind]).read_text("utf-8"))
    return Draft202012Validator(schema, registry=reg, format_checker=FormatChecker())


def schema_errors(doc: Any, kind: str = "record") -> list[str]:
    """Schema errors as "path: message" strings; empty when the document is valid."""
    v = _validator(kind)
    return [f"/{'/'.join(map(str, e.absolute_path))}: {e.message}"
            for e in sorted(v.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))]
