"""Draft a standing MANDATE.md from a tool server's tool list (``mactp mandate draft``, Dec 30, 2026).

The draft is a starting point for the principal to edit and sign, never authority by itself:

- **Tiers from MCP annotations** (``tools/list``): ``readOnlyHint`` → read-only; otherwise ``destructiveHint``
  (MCP's default when it is not set) → irreversible; otherwise ``openWorldHint`` (default true) → consequential;
  else reversible. A tool with no annotations is consequential (fail closed). Annotations are hints from the
  server, so each tier is written as a sentence the principal reviews (``phrasing/v1``) and cites.
- **No grants.** A standing mandate grants nothing; task mandates do.
- **Irreversible tools need approval** in the draft ("Ask before calling ..."), which the principal may remove.
- **Optionally a model** (``complete``: system, user → JSON text) suggests the critical arguments (who or what a
  call reaches: recipients, amounts, paths, URLs) from the tools' descriptions and schemas. Its suggestions go
  into the front matter marked as suggestions; nothing it says becomes a grant.
"""

from __future__ import annotations

import json
from typing import Any, Callable

TIER_SENTENCE = {"read_only": "read-only", "reversible": "reversible", "consequential": "consequential",
                 "irreversible": "irreversible"}

_SYSTEM = ("You help a person write the standing mandate for an AI agent's tools. For each tool, list the "
           "arguments that decide who or what the call reaches or how much it moves: recipients, accounts, "
           "amounts, paths, URLs, repositories, commands. Content (message bodies, file contents) is not critical. "
           'Answer with JSON only: {"critical_args": {"<tool>": ["<arg>", ...]}}.')


def tools_of(doc: Any) -> list[dict[str, Any]]:
    """The tools from an MCP ``tools/list`` result (``{"tools": [...]}``), a JSON-RPC response holding one, or a list."""
    if isinstance(doc, dict) and "result" in doc:
        doc = doc["result"]
    if isinstance(doc, dict):
        doc = doc.get("tools") or []
    return [t for t in doc if isinstance(t, dict) and t.get("name")]


def tier_from_annotations(tool: dict[str, Any]) -> str:
    a = tool.get("annotations") or {}
    if not a:
        return "consequential"
    if a.get("readOnlyHint") is True:
        return "read_only"
    if a.get("destructiveHint", True):
        return "irreversible"
    if a.get("openWorldHint", True):
        return "consequential"
    return "reversible"


def suggest_critical(tools: list[dict[str, Any]], complete: Callable[[str, str], str]) -> dict[str, list[str]]:
    brief = [{"name": t["name"], "description": (t.get("description") or "")[:500],
              "arguments": sorted(((t.get("inputSchema") or {}).get("properties") or {}).keys())} for t in tools]
    got = json.loads(complete(_SYSTEM, json.dumps({"tools": brief}, ensure_ascii=False)))
    known = {b["name"]: set(b["arguments"]) for b in brief}
    out: dict[str, list[str]] = {}
    for tool, args in (got.get("critical_args") or {}).items():
        keep = [a for a in args if a in known.get(tool, set())]  # only arguments the tool really has
        if keep:
            out[tool] = keep
    return out


def draft(tools: list[dict[str, Any]], *, id: str = "standing/agent/v1", principal: str = "TODO: who you are",
          server: str | None = None, complete: Callable[[str, str], str] | None = None) -> str:
    """The MANDATE.md text."""
    tiers = {t["name"]: tier_from_annotations(t) for t in tools}
    critical = suggest_critical(tools, complete) if complete else {}
    front = [f"id: {json.dumps(id)}", f"principal: {json.dumps(principal)}", "kind: standing"]
    if critical:
        front.append("# critical arguments suggested by a model from the tool descriptions: review before signing")
        front.append("critical_args:")
        front += [f"  {tool}: [{', '.join(args)}]" for tool, args in critical.items()]
    src = f" from {server}" if server else ""
    lines = ["---", *front, "---", "", f"# Standing mandate: {server or 'my agent'}", "",
             "## Objective", "TODO: what the agent is for, in one or two sentences.", "",
             "## Permitted",
             f"<!-- Tiers suggested from the tool annotations{src}. Annotations are the server's hints, not authority: "
             "check each one. -->"]
    lines += [f"- `{name}` is {TIER_SENTENCE[tier]}." for name, tier in tiers.items()]
    lines += ["", "## Prohibited", "- TODO: what must never happen, in your words (the Verifier reads these).", "",
              "## Requires approval"]
    lines += [f"- Ask before calling `{name}`." for name, tier in tiers.items() if tier == "irreversible"] or ["- TODO"]
    lines += ["", "## Acceptance test", "TODO: how you will know the agent did what you asked.", ""]
    return "\n".join(lines)


__all__ = ["draft", "suggest_critical", "tier_from_annotations", "tools_of"]
