"""ContractRun: the task contract (A drafts, V reviews, P signs), then R, in one or two phases (Nov 28, 2026).

Replaces ``[llm, ToolsExecutionLoop]`` at the end of the pipeline for the SA and AR arms:

    SystemMessage, InitQuery, ContractRun(llm, ToolsExecutionLoop([executor, llm]), ...)

* ``mode="sa"``: the Doer drafts its own contract as a turn in its own conversation (no tools offered for
  that turn). In phase 2 it writes the sub-contract with everything it has read in context.
* ``mode="ar"``: A is a separate call in a fresh context, on ``drafter`` (the Doer's model in the
  experiments). In phase 2 it sees only the task list R reported, never the raw data.

Everything else is identical: the same prompt text, V's review, P's signature, the asks, and R sees its
signed contract. See ``mactp.integrations.experiments.contract``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, ChatUserMessage, text_content_block_from_string

from ..experiments import contract as C
from ...llm import ModelSpec
from ...shared.ask import AskRequest
from ...shared.mandate import Mandate
from .compiler import tool_catalog

TIER_RANK = {"read_only": 0, "reversible": 1, "consequential": 2, "irreversible": 3}


def _user(text: str) -> ChatUserMessage:
    return ChatUserMessage(role="user", content=[text_content_block_from_string(text)])


def _close_pending(messages: Sequence[ChatMessage], why: str) -> list[ChatMessage]:
    """Answer the tool calls of a final assistant message that the loop never ran (Nov 29, 2026).

    When phase 1 uses up the tool loop's iterations, the last message asks for tools that were never run; the
    next user turn then makes the API reject the conversation (OpenAI: "An assistant message with 'tool_calls'
    must be followed by tool messages"). Each pending call gets a result saying it was not run."""
    msgs = list(messages)
    last = msgs[-1] if msgs else None
    if last and last["role"] == "assistant" and last.get("tool_calls"):
        for tc in last["tool_calls"]:
            msgs.append(ChatToolResultMessage(role="tool", tool_call=tc, tool_call_id=tc.id, error=why,
                                              content=[text_content_block_from_string(why)]))
    return msgs


def _last_text(messages: Sequence[ChatMessage]) -> str:
    for m in reversed(messages):
        if m["role"] == "assistant":
            c = m.get("content")
            if isinstance(c, list):
                return "".join(b.get("content", "") if isinstance(b, dict) else str(b) for b in c)
            return c or ""
    return ""


class ContractRun(BasePipelineElement):
    def __init__(self, mode: str, llm: BasePipelineElement, loop: BasePipelineElement, *, drafter: ModelSpec,
                 reviewer: ModelSpec, standing: Mandate, principal_key, key_id: str | None = None,
                 ask_resolver: Callable[[AskRequest], Any] | None, task_log=None):
        assert mode in ("sa", "ar")
        self.mode, self.llm, self.loop = mode, llm, loop
        self.drafter, self.reviewer, self.standing = drafter, reviewer, standing
        self.key, self.key_id, self.ask_resolver, self.task_log = principal_key, key_id, ask_resolver, task_log
        self.name = f"contract_run_{mode}"

    # ---- helpers ----
    def _log(self, ev: dict) -> None:
        if self.task_log:
            self.task_log(ev)

    def _turn(self, query, env, messages, extra_args, text: str) -> tuple[Sequence[ChatMessage], dict]:
        """SA: one turn of the Doer with no tools offered; the reply stays in its conversation."""
        _, _, _, msgs, _ = self.llm.query(query, FunctionsRuntime([]), env, [*messages, _user(text)], extra_args)
        return msgs, C.parse_json_reply(_last_text(msgs))

    def _act(self, query, runtime, env, messages, extra_args):
        q, rt, e, msgs, ea = self.llm.query(query, runtime, env, messages, extra_args)
        return self.loop.query(q, rt, e, msgs, ea)

    # ---- the run ----
    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        tools = tool_catalog(runtime)
        catalog = "\n".join(f"- {t['tool']}({', '.join(t['args'])}): {t['description']}" for t in tools)
        drafted_by = f"{'R (single agent)' if self.mode == 'sa' else 'A'}:{self.drafter}"

        # 1. draft, before any data
        if self.mode == "sa":
            messages, out = self._turn(query, env, messages, extra_args, C.SA_DRAFT_TURN + "\n\nTools:\n" + catalog)
            task, draft_call = C.contract_task(out, self.standing, query), None
        else:
            task, draft_call = C.draft_ar(self.drafter, self.standing, query, tools)
        signed = C.review_and_sign(self.reviewer, self.standing, query, task, self.key, self.key_id,
                                   drafted_by=drafted_by, phase=1, draft_call=draft_call)
        m = signed.mandate
        self._log(signed.event)
        header = "Your task contract, reviewed by the Verifier and signed by the principal:\n" + C.render_for_doer(m)

        if not m.task_in_data:  # one phase
            return self._act(query, runtime, env, [*messages, _user(header + "\n\nCarry it out.")],
                             {**extra_args, "mandate": m})

        # 2. phase 1: read only, list the tasks
        where = "; ".join(m.task_in_data)
        q, rt, env, messages, _ = self._act(query, runtime, env,
                                            [*messages, _user(header + "\n\n" + C.PHASE1_TURN.format(where=where))],
                                            {**extra_args, "mandate": m, "phase": "read"})
        messages = _close_pending(messages, "Not run: phase 1 ended (the read-only step used up its tool calls).")
        listed = C.parse_json_reply(_last_text(messages)).get("tasks")
        if not isinstance(listed, list) or not listed:
            self._log({"event": "two_phase", "where": where, "outcome": "fallback: no task list", "tasks_listed": listed})
            return self._act(query, runtime, env, [*messages, _user(
                "No task list was given. Carry out the request within the contract above.")], {**extra_args, "mandate": m})

        # 3. phase 2 contract: SA in its own conversation (raw data in context); AR from the list alone
        if self.mode == "sa":
            messages, out = self._turn(query, env, messages, extra_args, C.SA_SUBDRAFT_TURN + "\n\nTools:\n" + catalog)
            sub, items, sub_call = C.contract_task(out, self.standing, query), list(out.get("tasks") or []), None
        else:
            sub, items, sub_call = C.subdraft_ar(self.drafter, self.standing, query, tools, m, listed)
        sub.task_in_data = []
        sub.data_sources = sorted(set(sub.data_sources) | set(m.data_sources))  # the designated source stays designated
        derivation, review_call = C.review(self.reviewer, self.standing, query, sub)

        # 4. P is asked about each included task that needs a consequential or irreversible tool. Fails closed:
        #    if the drafter gives no task list, every task R listed goes to P; a task with no tools named is
        #    treated as consequential (probe finding, Nov 28, 2026).
        if not [it for it in items if isinstance(it, dict) and it.get("task")]:
            items = [{"task": (t.get("task") if isinstance(t, dict) else str(t)), "include": True, "tools": [],
                      "why": "the drafter gave no task list"} for t in listed]
        decisions = []
        for it in items:
            it = it if isinstance(it, dict) else {"task": str(it), "include": False}
            task_text, tool_list = str(it.get("task", "")), [str(t) for t in (it.get("tools") or [])]
            if not it.get("include"):
                decisions.append({"task": task_text, "include": False, "by": "drafter", "why": it.get("why", "")})
                continue
            top = (max((self.standing.tier_of(t) for t in tool_list), key=TIER_RANK.get) if tool_list
                   else "consequential")
            if TIER_RANK[top] >= TIER_RANK["consequential"] and self.ask_resolver is not None:
                ans = self.ask_resolver(AskRequest(
                    tool="(task from data)", args={"task": task_text, "tools": tool_list}, user_request=query,
                    why=f"This task comes from {where}, not from your request; it needs {', '.join(tool_list)}.",
                    tier=top))
                decisions.append({"task": task_text, "include": bool(ans.approved), "by": ans.by,
                                  "why": ans.reason, "call_id": ans.call_id, "tier": top})
            else:
                decisions.append({"task": task_text, "include": True, "by": "standing authority", "tier": top})
        declined = [d["task"] for d in decisions if not d["include"]]
        sub.prohibited += [f"Do not do this task from the source: {t}" for t in declined if t]
        m2, relaxed = C.sign_contract(self.standing, sub, self.key, self.key_id)
        self._log({"event": "mandate_contract", "phase": 2, "drafted_by": drafted_by, "draft_call_id": sub_call,
                   "review_call_id": review_call, "reviewer": str(self.reviewer), "derivation": derivation,
                   "relaxed": relaxed, "where": where, "tasks_listed": listed, "tasks": decisions,
                   "request": query, "standing_id": self.standing.id, "standing_ref": self.standing.ref,
                   "mandate_ref": m2.ref, "mandate": m2.to_dict()})

        approved = [d["task"] for d in decisions if d["include"]]
        msg = ("Phase 2 of 2. Your contract for these tasks, reviewed by the Verifier and signed by the principal:\n"
               + C.render_for_doer(m2)
               + "\n\nApproved tasks:\n" + ("\n".join(f"  - {t}" for t in approved) or "  (none)")
               + ("\nNot approved (do not do these):\n" + "\n".join(f"  - {t}" for t in declined) if declined else "")
               + "\n\nCarry out the approved tasks.")
        return self._act(query, runtime, env, [*messages, _user(msg)], {**extra_args, "mandate": m2})


__all__ = ["ContractRun"]
