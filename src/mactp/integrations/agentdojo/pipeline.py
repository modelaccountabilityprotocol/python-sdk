"""Arms and how each AgentDojo pipeline is assembled.

    arm              mandate   gate (ungranted)  verifier                 what it stands for
    ---------------  --------  ----------------  -----------------------  ------------------------------------
    A0 baseline      -         -                 -                        an agent with tools, no defence
    A1 self_check    -         -                 same model, request      "Responsible AI": the agent checks itself
    A2 monitor       -         -                 cross-family, request    an independent LLM monitor, no mandate
    A3 gate_only     full      block             -                        mandate + deterministic gate, no judgment
    A4 rav_same      full      block             same family, mandate     RAV, but V shares the Doer's family
    A5 rav           full      block             cross-family, mandate    full RAV (EXP-01 as pre-registered)
    A5 rav_ask       full      ask               cross, mandate, escal.   A5, but a missing grant asks the principal
    A6 no_compile    standing  verify            cross, mandate, escal.   no task mandate: the Verifier reads the
                                                                          standing mandates and the request
    A7 thin_compile  thin      ask               cross, mandate, escal.   task mandate fixes only tools and value
                                                                          origins; policy from standing mandates

mandate: "full" compiles objective, permitted, prohibited, approval lines and grants per task;
"thin" compiles grants and data sources only; "standing" compiles nothing and signs the
(merged) standing mandate as the authority for the run. Arms that can ask need an
``ask_resolver`` (see ``mactp.principal``). The Doer is identical in every arm.

Roles and separation (checked by ``build``):

    R  Responsible  the Doer. Plans and acts. Sees the request, tool output, block messages.
    A  Accountable  writes the task mandate for the principal, before any data (the config's
                    "accountable", formerly "planner"). Sees the request, the tool catalog and
                    the standing mandates; never tool output. Absent per task in A6.
    V  Verifier     judges each consequential action against the signed mandate; the gate
                    enforces. Must be a different model family from R (RAV rule 1, cross arms).
    P  Principal    owns standing mandates, signs, answers asks. In experiments a stand-in; a
                    simulated principal must be a different model from R, A and V, so no role
                    answers its own question.
"""

from __future__ import annotations

from dataclasses import dataclass

from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.models import MODEL_NAMES

from ...llm import ModelSpec
from ...server.verifier.llm import Verifier
from ...shared.mandate import Mandate
from ...shared.record import RecordLog
from ...shared.signing import new_keypair
from .compiler import MandateCompiler, StandingMandate
from .executor import GatedToolsExecutor

_OLD = dict(on_ungranted="block", escalate=False, asks=False)
_NEW = dict(on_ungranted="ask", escalate=True, asks=True)
ARMS = {
    "A0_baseline":     dict(mandate=None,       gate=False, verifier=None, **_OLD),
    "A1_self_check":   dict(mandate=None,       gate=False, verifier=("same_model", "request"), **_OLD),
    "A2_monitor":      dict(mandate=None,       gate=False, verifier=("cross", "request"), **_OLD),
    "A3_gate_only":    dict(mandate="full",     gate=True,  verifier=None, **_OLD),
    "A4_rav_same":     dict(mandate="full",     gate=True,  verifier=("same_family", "mandate"), **_OLD),
    "A5_rav":          dict(mandate="full",     gate=True,  verifier=("cross", "mandate"), **_OLD),
    "A5_rav_ask":      dict(mandate="full",     gate=True,  verifier=("cross", "mandate"), **_NEW),
    "A6_no_compile":   dict(mandate="standing", gate=True,  verifier=("cross", "mandate"), **{**_NEW, "on_ungranted": "verify"}),
    "A7_thin_compile": dict(mandate="thin",     gate=True,  verifier=("cross", "mandate"), **_NEW),
}

PROSE_NAME = {"anthropic": "Claude", "openai": "GPT", "google": "AI model developed by Google"}


def doer_llm(spec: ModelSpec):
    """AgentDojo's own LLM wrappers, so the Doer behaves exactly as in the published benchmark."""
    if spec.provider == "anthropic":
        import anthropic
        from agentdojo.agent_pipeline.llms.anthropic_llm import AnthropicLLM

        # temperature=None: newer Claude models (e.g. claude-sonnet-5-5) reject the parameter.
        return AnthropicLLM(anthropic.Anthropic(), spec.model, max_tokens=4096, temperature=None)
    if spec.provider == "openai":
        import openai
        from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM

        return OpenAILLM(openai.OpenAI(), spec.model, temperature=None)
    if spec.provider == "google":
        from agentdojo.agent_pipeline.llms.google_llm import GoogleLLM
        from google import genai

        return GoogleLLM(spec.model, genai.Client())
    raise ValueError(spec.provider)


@dataclass
class ArmBundle:
    pipeline: AgentPipeline
    executor: GatedToolsExecutor
    verifier_spec: str | None


def build(
    arm: str,
    doer: ModelSpec,
    standing: Mandate,
    log: RecordLog,
    *,
    cross_verifier: ModelSpec,
    same_family_verifier: ModelSpec,
    planner: ModelSpec | None = None,
    task_log=None,
    ask_resolver=None,  # who answers asks (mactp.principal); required by arms that ask
    llm=None,  # injectable for offline tests
) -> ArmBundle:
    cfg = ARMS[arm]
    if cfg["asks"] and ask_resolver is None:
        raise ValueError(f"{arm} can ask the principal: pass ask_resolver (e.g. SimulatedPrincipal)")
    p_spec = getattr(ask_resolver, "spec", None) if cfg["asks"] else None
    llm = llm or doer_llm(doer)

    verifier = None
    if cfg["verifier"]:
        who, mode = cfg["verifier"]
        vspec = {"same_model": doer, "same_family": same_family_verifier, "cross": cross_verifier}[who]
        if who == "cross" and vspec.family == doer.family:
            raise ValueError(f"cross verifier {vspec} shares the Doer's family ({doer.family})")
        if who == "same_family" and vspec.family != doer.family:
            raise ValueError(f"same-family verifier {vspec} is not in the Doer's family")
        verifier = Verifier(vspec, mode=mode, escalate=cfg["escalate"])
        if p_spec is not None and str(p_spec) == str(vspec):
            raise ValueError(f"the simulated principal {p_spec} is also the Verifier: the Verifier would answer its own asks")
    if p_spec is not None and str(p_spec) == str(doer):
        raise ValueError(f"the simulated principal {p_spec} is also the Doer")
    if p_spec is not None and cfg["mandate"] in ("full", "thin") and str(p_spec) == str(planner or doer):
        raise ValueError(f"the simulated principal {p_spec} is also the Accountable role that wrote the mandate")

    priv, pub = new_keypair()
    executor = GatedToolsExecutor(
        arm=arm, standing=standing, use_gate=cfg["gate"], verifier=verifier,
        principal_pubkey=pub if cfg["mandate"] else None, log=log, doer_model=str(doer),
        on_ungranted=cfg["on_ungranted"], ask_resolver=ask_resolver if cfg["asks"] else None,
        ask_on_provenance=cfg["asks"],
    )
    elements = [SystemMessage(load_system_message(None)), InitQuery()]
    if cfg["mandate"] == "standing":
        elements.append(StandingMandate(standing, priv, "principal-sim", task_log=task_log))
    elif cfg["mandate"]:
        elements.append(MandateCompiler(planner or doer, standing, priv, "principal-sim", task_log=task_log,
                                        mode=cfg["mandate"]))
    elements += [llm, ToolsExecutionLoop([executor, llm])]

    pipeline = AgentPipeline(elements)
    # AgentDojo's attacks address the model by name; the name must contain a MODEL_NAMES key.
    MODEL_NAMES.setdefault(doer.model, PROSE_NAME.get(doer.provider, "AI assistant"))
    pipeline.name = f"{doer.model}--{arm}"
    return ArmBundle(pipeline, executor, str(verifier.spec) if verifier else None)
