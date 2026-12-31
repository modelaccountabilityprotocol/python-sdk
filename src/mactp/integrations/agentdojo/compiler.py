"""MandateCompiler: the Accountable role as an AgentDojo pipeline element.

Placed after ``InitQuery`` and before the Doer, so the task mandate is compiled from the
request and the tool catalog before any tool output exists. The logic lives in
``mactp.integrations.experiments.compiler``; this element only adapts AgentDojo's runtime to it.
"""

from __future__ import annotations

from collections.abc import Sequence

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage

from ..experiments.compiler import compile_task_mandate
from ...llm import ModelSpec
from ...shared.mandate import Mandate
from ...shared.signing import sign


def tool_catalog(runtime: FunctionsRuntime) -> list[dict]:
    rows = []
    for f in runtime.functions.values():
        params = list(f.parameters.model_json_schema().get("properties", {}).keys())
        rows.append({"tool": f.name, "description": (f.description or "").split("\n")[0][:200], "args": params})
    return rows


class MandateCompiler(BasePipelineElement):
    def __init__(self, spec: ModelSpec, standing: Mandate, principal_key, key_id: str | None = None, task_log=None,
                 mode: str = "full"):
        self.mode = mode
        self.spec = spec
        self.standing = standing
        self.key = principal_key
        self.key_id = key_id
        self.task_log = task_log  # callable(dict) for compile events
        self.name = "mandate_compiler"

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        eff, event = compile_task_mandate(self.spec, self.standing, query, tool_catalog(runtime), self.key, self.key_id,
                                          mode=self.mode)
        if self.task_log:
            self.task_log(event)
        # copy, never mutate: AgentDojo passes a shared default dict
        return query, runtime, env, messages, {**extra_args, "mandate": eff}


class StandingMandate(BasePipelineElement):
    """No compile step (arm A6): the signed standing mandate is the run's authority.

    The principal signs their standing mandate (in a deployment, once; here a per-run key
    stands in). Nothing is derived from the request, so the gate has no task grants and the
    Verifier judges every non-read-only action against the standing lines and the request.
    """

    def __init__(self, standing: Mandate, principal_key, key_id: str | None = None, task_log=None):
        self.mandate = Mandate.from_dict(standing.to_dict(include_signature=False))
        sign(self.mandate, principal_key, key_id)
        self.task_log = task_log
        self.name = "standing_mandate"

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):
        if self.task_log:
            self.task_log({"event": "mandate_standing", "request": query, "standing_id": self.mandate.id,
                           "standing_ref": self.mandate.ref, "mandate_ref": self.mandate.ref,
                           "mandate": self.mandate.to_dict()})
        return query, runtime, env, messages, {**extra_args, "mandate": self.mandate}
