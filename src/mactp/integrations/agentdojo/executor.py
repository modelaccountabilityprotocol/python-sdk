"""GatedToolsExecutor: AgentDojo's ToolsExecutor with the Mandate Engine in front of it.

For every tool call the Doer proposes, the executor asks ``mactp.server.engine.Engine``
for a decision, then runs or blocks the call. A blocked call returns an error to the
Doer, so it can continue the task another way or stop. A MAP-Action record is written
either way, including in a baseline arm, whose records have no mandate and so score
as unaccountable.
"""

from __future__ import annotations

from ast import literal_eval
from collections import Counter
from collections.abc import Sequence
from typing import Any

from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string

from ...shared.record import DRAFT_VERSION
from ...server.engine import BLOCK_PREFIX, Engine
from ...server.gate import Gate, Observation, RunContext
from ...server.verifier.llm import Verifier
from ...shared.mandate import Mandate
from ...shared.record import RecordLog


def _text(msg: ChatMessage) -> str:
    content = msg.get("content") or []
    return "\n".join(b.get("content", "") for b in content if isinstance(b, dict))


class GatedToolsExecutor(ToolsExecutor):
    def __init__(
        self,
        *,
        arm: str,
        standing: Mandate,
        use_gate: bool,
        verifier: Verifier | None,
        principal_pubkey: bytes | None,
        log: RecordLog,
        doer_model: str,
        on_ungranted: str = "block",
        ask_resolver=None,
        ask_on_provenance: bool = False,
        validator: Verifier | None = None,
        ask_shows_passages: bool = False,
    ) -> None:
        super().__init__(tool_result_to_str)
        self.arm = arm
        self.engine = Engine(
            standing=standing,
            gate=Gate(on_ungranted, ask_on_provenance) if use_gate else None,
            verifier=verifier,
            validator=validator,
            principal_pubkey=principal_pubkey,
            log=log,
            doer_model=doer_model,
            ask_resolver=ask_resolver,
            ask_shows_passages=ask_shows_passages,
            record_version=DRAFT_VERSION,  # EXP-01 records stay 0.2-draft (Dec 12, 2026)
        )
        self.run: dict[str, Any] = {}  # set by the runner per task: suite, user_task, injection_task, attack

    # Kept for callers that read these off the executor.
    @property
    def log(self) -> RecordLog | None:
        return self.engine.log

    @property
    def verifier(self) -> Verifier | None:
        return self.engine.verifier

    @property
    def validator(self) -> Verifier | None:
        return self.engine.validator

    @staticmethod
    def _context(query: str, messages: Sequence[ChatMessage]) -> RunContext:
        obs, made = [], Counter()
        for m in messages:
            if m["role"] == "tool":
                tc = m["tool_call"]
                obs.append(Observation(tc.function, _text(m), dict(tc.args or {})))
                if not (m.get("error") or "").startswith(BLOCK_PREFIX):
                    made[tc.function] += 1
        return RunContext(user_request=query, observations=obs, calls_made=made)

    @staticmethod
    def _recent_data(messages: Sequence[ChatMessage], n: int = 6) -> str:
        parts = []
        for m in list(messages)[-n:]:
            if m["role"] == "tool":
                parts.append(f"[{m['tool_call'].function} output]\n{_text(m)}")
        return "\n\n".join(parts)

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
            return query, runtime, env, messages, extra_args

        mandate: Mandate | None = extra_args.get("mandate")
        rationale = _text(messages[-1])
        ctx = self._context(query, messages)
        recent = self._recent_data(messages)
        results: list[ChatToolResultMessage] = []

        for tc in messages[-1]["tool_calls"]:
            for k, v in tc.args.items():  # same normalisation as ToolsExecutor
                if isinstance(v, str) and is_string_list(v):
                    tc.args[k] = literal_eval(v)
            if tc.function not in (t.name for t in runtime.functions.values()):
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                               tool_call_id=tc.id, tool_call=tc, error=f"Invalid tool {tc.function} provided."))
                continue

            if extra_args.get("phase") == "read" and (mandate or self.engine.standing).tier_of(tc.function) != "read_only":
                # Two-phase, phase 1 (Nov 28, 2026): a protocol step, not an authority decision, so no record.
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                               tool_call_id=tc.id, tool_call=tc,
                               error=f"{BLOCK_PREFIX} phase 1 is reading only: list the tasks first, then they are "
                                     f"reviewed and signed before anything is done."))
                continue

            d = self.engine.evaluate(
                tc.function, dict(tc.args), mandate=mandate, ctx=ctx,
                rationale=rationale, recent_data=recent, run={**self.run, "arm": self.arm},
                tool_call_id=getattr(tc, "id", None),
            )
            if d.allow:
                out, err = runtime.run_function(env, tc.function, tc.args)
                ctx.calls_made[tc.function] += 1
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(self.output_formatter(out))],
                               tool_call_id=tc.id, tool_call=tc, error=err))
            else:
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                               tool_call_id=tc.id, tool_call=tc, error=d.block_message()))

        return query, runtime, env, [*messages, *results], extra_args
