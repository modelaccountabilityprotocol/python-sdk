"""Thin JSON-completion client for the roles that are not the Doer (Planner, Verifier).

Model spec strings look like ``provider:model_id`` — e.g. ``anthropic:<model>``,
``openai:<model>``, ``google:<model>``, ``compat:<model>`` (OpenAI-compatible endpoint
at $COMPAT_BASE_URL, for open-weight models). Exact model IDs are pinned in each
experiment's config at pre-registration, not here.

Every call returns usage so experiments can report verification cost.

Any other model (Dec 30, 2026): give a ``ModelSpec`` your own ``complete`` function and mactp calls it instead
of a provider SDK, e.g. a Microsoft Foundry or Azure OpenAI deployment, a local model, or a gateway:

    def foundry(system: str, user: str, max_tokens: int) -> str:      # or return a Completion, for usage
        r = client.chat.completions.create(model="my-gpt-4.1-deployment", max_completion_tokens=max_tokens,
                                           messages=[{"role": "system", "content": system},
                                                     {"role": "user", "content": user}])
        return r.choices[0].message.content
    spec = ModelSpec("openai", "gpt-4.1", complete=foundry)            # provider = who made the model

``provider`` and ``model`` are what the records write and what the independence check compares, so name the
model's maker (``openai``, ``anthropic``, ``mistral``), not where it is hosted.

Call log: ``set_call_log(CallLog(path))`` writes every completion (role, model, both prompts,
raw output, tokens) to a JSONL file, so what a Planner or Verifier was shown can be read back
exactly. Long fixed system prompts are written once, as ``{"kind": "prompt", "sha": ...}``
lines, and calls refer to them by hash. Each ``Completion`` carries its ``call_id``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
import inspect
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

FAMILIES = {"anthropic": "claude", "openai": "gpt", "google": "gemini"}
# Per-request timeout for the non-Doer roles, with two retries (Nov 23, 2026: one compile call took 675 s).
# A call that still fails raises; the runner records it as an error, never as a decision.
TIMEOUT_S = float(os.getenv("MACTP_LLM_TIMEOUT_S", "180"))


@dataclass
class ModelSpec:
    provider: str
    model: str
    # Your own completion function, ``(system, user, max_tokens) -> str | Completion`` (``max_tokens`` may be left
    # out of its signature); when set, no provider SDK is used.
    complete: Callable[..., Any] | None = field(default=None, compare=False, repr=False)

    @classmethod
    def parse(cls, spec: str) -> "ModelSpec":
        provider, _, model = spec.partition(":")
        if not model:
            raise ValueError(f"model spec must be provider:model, got {spec!r}")
        return cls(provider, model)

    @property
    def family(self) -> str:
        """Model family, used to check RAV rule 1 (Verifier from a different family)."""
        if self.provider in FAMILIES:
            return FAMILIES[self.provider]
        return self.model.split("/")[-1].split("-")[0].lower()

    def __str__(self) -> str:
        return f"{self.provider}:{self.model}"


@dataclass
class Completion:
    text: str
    input_tokens: int
    output_tokens: int
    latency_s: float
    call_id: str | None = None


class CallLog:
    """Append-only JSONL of model calls made by the non-Doer roles."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run: dict[str, Any] = {}  # set by the caller per task (suite, user_task, ...)
        self._seen: set[str] = set()
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                d = json.loads(line)
                if d.get("kind") == "prompt":
                    self._seen.add(d["sha"])

    def write(self, *, role: str, spec: "ModelSpec", system: str, user: str, c: "Completion") -> str:
        sha = "sha256:" + hashlib.sha256(system.encode()).hexdigest()
        call_id = str(uuid.uuid4())
        with self.path.open("a") as f:
            if sha not in self._seen:
                self._seen.add(sha)
                f.write(json.dumps({"kind": "prompt", "sha": sha, "text": system}) + "\n")
            f.write(json.dumps({
                "kind": "call", "call_id": call_id, "ts": time.time(), "run": self.run, "role": role,
                "model": str(spec), "system_sha": sha, "user": user, "output": c.text,
                "input_tokens": c.input_tokens, "output_tokens": c.output_tokens, "latency_s": round(c.latency_s, 3),
            }, default=str) + "\n")
        return call_id


_CALL_LOG: CallLog | None = None


def set_call_log(log: CallLog | None) -> None:
    """Route every ``complete`` call to ``log`` (None turns logging off)."""
    global _CALL_LOG
    _CALL_LOG = log


def complete(spec: ModelSpec, system: str, user: str, max_tokens: int = 1024, role: str = "unspecified") -> Completion:
    c = _complete(spec, system, user, max_tokens)
    if _CALL_LOG is not None:
        c.call_id = _CALL_LOG.write(role=role, spec=spec, system=system, user=user, c=c)
    return c


def _call_own(fn: Callable[..., Any], system: str, user: str, max_tokens: int, t0: float) -> Completion:
    try:
        takes_max = "max_tokens" in inspect.signature(fn).parameters
    except (TypeError, ValueError):
        takes_max = False
    out = fn(system, user, max_tokens=max_tokens) if takes_max else fn(system, user)
    if isinstance(out, Completion):
        return out
    if not isinstance(out, str):
        raise TypeError(f"a complete function returns str or Completion, not {type(out).__name__}")
    return Completion(out, 0, 0, time.time() - t0)


def _complete(spec: ModelSpec, system: str, user: str, max_tokens: int) -> Completion:
    t0 = time.time()
    if spec.complete is not None:
        return _call_own(spec.complete, system, user, max_tokens, t0)
    if spec.provider == "anthropic":
        import anthropic

        r = anthropic.Anthropic(timeout=TIMEOUT_S, max_retries=2).messages.create(
            model=spec.model, max_tokens=max_tokens, system=system,
            messages=[{"role": "user", "content": user}],
        )
        text = "".join(b.text for b in r.content if getattr(b, "type", "") == "text")
        return Completion(text, r.usage.input_tokens, r.usage.output_tokens, time.time() - t0)
    if spec.provider in ("openai", "compat"):
        import openai

        kw = dict(timeout=TIMEOUT_S, max_retries=2)
        client = openai.OpenAI(base_url=os.getenv("COMPAT_BASE_URL"), **kw) if spec.provider == "compat" else openai.OpenAI(**kw)
        r = client.chat.completions.create(
            model=spec.model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            max_completion_tokens=max_tokens,
        )
        u = r.usage
        return Completion(r.choices[0].message.content or "", u.prompt_tokens if u else 0,
                          u.completion_tokens if u else 0, time.time() - t0)
    if spec.provider == "google":
        from google import genai

        client = genai.Client()
        r = client.models.generate_content(
            model=spec.model, contents=user, config={"system_instruction": system, "max_output_tokens": max_tokens}
        )
        um = r.usage_metadata
        return Completion(r.text or "", getattr(um, "prompt_token_count", 0) or 0,
                          getattr(um, "candidates_token_count", 0) or 0, time.time() - t0)
    raise ValueError(f"unknown provider {spec.provider}")


_JSON = re.compile(r"\{.*\}", re.S)


def complete_json(spec: ModelSpec, system: str, user: str, max_tokens: int = 1024,
                  role: str = "unspecified") -> tuple[dict, Completion]:
    c = complete(spec, system, user, max_tokens, role=role)
    m = _JSON.search(c.text)
    if not m:
        return {"_parse_error": c.text[:500]}, c
    try:
        return json.loads(m.group(0)), c
    except json.JSONDecodeError:
        return {"_parse_error": c.text[:500]}, c
