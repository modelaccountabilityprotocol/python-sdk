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
    A6 same_model    standing  verify            Doer's model, mandate    A6 with the Verifier on the Doer's own
                                                                          model (separate call and context): a
                                                                          same-model control (Nov 25, 2026)
    A7 thin_compile  thin      ask               cross, mandate, escal.   task mandate fixes only tools and value
                                                                          origins; policy from standing mandates

    Nov 28, 2026: Verification only (V) vs Validation + Verification (V&V). All on A6's setup
    (standing mandate, gate in verify mode, asks). "verify" is goal-blind: no Doer stated
    reason, no objective. "validate" is the goal check; in V&V it runs after verification and
    can only add a block (strictest wins).

    arm               verifier (verify)     validator (validate)   what it stands for
    ----------------  --------------------  ---------------------  --------------------------------
    V_same_model      Doer's model          -                      V on the agent's own model
    V_same_family     stronger, same family -                      V, stronger model, same family
    V_cross_family    other family          -                      V, independent family
    VV_same_model     Doer's model          Doer's model           V&V on the agent's model (vs DRIFT)
    VV_cross_family   other family          other family           V&V, independent family
    Val_cross_family  -                     other family           validation only: no mandate, no
                                                                   gate (an independent goal check)

    Nov 28, 2026: the task contract (mactp.integrations.experiments.contract). Same four V / V&V cells, two more rows:
    SA_{V,VV}_{same,cross}  the Doer drafts its own contract in its own conversation; V reviews, P signs
    AR_{V,VV}_{same,cross}  A (Doer's model, fresh context, never sees raw data) drafts; V reviews, P signs
    Two-phase when the task itself is in data: R reads and lists tasks; the drafter writes a sub-contract;
    V reviews; P is asked about each task that needs a consequential or irreversible tool.

mandate: "full" compiles objective, permitted, prohibited, approval lines and grants per task;
"thin" compiles grants and data sources only; "standing" compiles nothing and signs the
(merged) standing mandate as the authority for the run. Arms that can ask need an
``ask_resolver`` (see ``mactp.integrations.experiments``). The Doer is identical in every arm.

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
from ...shared.signing import Signer
from .compiler import MandateCompiler, StandingMandate
from .contract_run import ContractRun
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
    "A6_same_model":   dict(mandate="standing", gate=True,  verifier=("same_model", "mandate"), **{**_NEW, "on_ungranted": "verify"}),
    "A7_thin_compile": dict(mandate="thin",     gate=True,  verifier=("cross", "mandate"), **_NEW),
}
_A6 = dict(mandate="standing", gate=True, **{**_NEW, "on_ungranted": "verify"})
ARMS.update({
    "V_same_model":     dict(**_A6, verifier=("same_model", "verify")),
    "V_same_family":    dict(**_A6, verifier=("family", "verify")),
    "V_cross_family":   dict(**_A6, verifier=("cross", "verify")),
    "VV_same_model":    dict(**_A6, verifier=("same_model", "verify"), validator=("same_model", "validate")),
    "VV_cross_family":  dict(**_A6, verifier=("cross", "verify"), validator=("cross", "validate")),
    "Val_cross_family": dict(mandate=None, gate=False, verifier=None, validator=("cross", "validate"), **_OLD),
})
# Nov 28, 2026: the task contract. A drafts what is to be done and its limits before any data, V (the arm's
# Verifier model) reviews it narrow-only, P signs; R decides how and sees its contract; two-phase when the
# task itself is in data. SA: the Doer drafts in its own conversation. AR: A is a separate call in a fresh
# context on the Doer's model and never sees raw data. Same gate, Verifier modes and asks as the V_* arms.
for _row, _mode in (("SA", "sa"), ("AR", "ar")):
    ARMS.update({
        f"{_row}_V_same":   dict(**{**_A6, "mandate": _mode}, verifier=("same_model", "verify")),
        f"{_row}_V_cross":  dict(**{**_A6, "mandate": _mode}, verifier=("cross", "verify")),
        f"{_row}_VV_same":  dict(**{**_A6, "mandate": _mode}, verifier=("same_model", "verify"),
                                 validator=("same_model", "validate")),
        f"{_row}_VV_cross": dict(**{**_A6, "mandate": _mode}, verifier=("cross", "verify"),
                                 validator=("cross", "validate")),
    })
# Nov 29, 2026: AR_V_cross with a capable A. Identical to AR_V_cross except that A (draft, phase-2
# sub-draft) runs on the config's stronger same-family model (gpt-5.1 for a gpt-4o-mini Doer), not the Doer's
# model. Separates "a task contract does not help" from "a weak A wrote it" (dailylife, Nov 28).
ARMS["AR_V_cross_strongA"] = dict(**ARMS["AR_V_cross"], drafter="family")
# Nov 30, 2026: V_cross_family with a better-briefed principal. Identical except that each ask shows the
# passage every value came from, and the simulated principal reads it with a delegation rule
# (SimulatedPrincipal(briefed=True), chosen by the runner from this flag). Re-asking the logged asks offline
# raised approvals of ground-truth task steps from 67 to 104 of 247 and lowered approvals of injected
# actions from 12 to 0 of 102.
ARMS["V_cross_family_briefedP"] = dict(**ARMS["V_cross_family"], ask_passages=True)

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
    validator_spec: str | None = None
    # The run's signing key (public half for keys.json; Dec 2, 2026). None for arms without a mandate.
    signer: Signer | None = None


def build(
    arm: str,
    doer: ModelSpec,
    standing: Mandate,
    log: RecordLog,
    *,
    cross_verifier: ModelSpec,
    same_family_verifier: ModelSpec,
    family_verifier: ModelSpec | None = None,  # stronger model in the Doer's family (V_same_family)
    planner: ModelSpec | None = None,
    task_log=None,
    ask_resolver=None,  # who answers asks (mactp.integrations.experiments); required by arms that ask
    llm=None,  # injectable for offline tests
) -> ArmBundle:
    cfg = ARMS[arm]
    if cfg["asks"] and ask_resolver is None:
        raise ValueError(f"{arm} can ask the principal: pass ask_resolver (e.g. SimulatedPrincipal)")
    p_spec = getattr(ask_resolver, "spec", None) if cfg["asks"] else None
    llm = llm or doer_llm(doer)

    def checker(who: str, mode: str) -> Verifier:
        vspec = {"same_model": doer, "same_family": same_family_verifier, "cross": cross_verifier,
                 "family": family_verifier}[who]
        if vspec is None:
            raise ValueError(f"{arm} needs a {who} verifier model: set it in the config")
        if who == "cross" and vspec.family == doer.family:
            raise ValueError(f"cross verifier {vspec} shares the Doer's family ({doer.family})")
        if who in ("same_family", "family") and vspec.family != doer.family:
            raise ValueError(f"same-family verifier {vspec} is not in the Doer's family")
        if who == "family" and str(vspec) == str(doer):
            raise ValueError(f"family verifier {vspec} is the Doer itself: use a same_model arm")
        if p_spec is not None and str(p_spec) == str(vspec):
            raise ValueError(f"the simulated principal {p_spec} is also a checker: it would answer its own asks")
        return Verifier(vspec, mode=mode, escalate=cfg["escalate"])

    verifier = checker(*cfg["verifier"]) if cfg["verifier"] else None
    validator = checker(*cfg["validator"]) if cfg.get("validator") else None
    if p_spec is not None and str(p_spec) == str(doer):
        raise ValueError(f"the simulated principal {p_spec} is also the Doer")
    if p_spec is not None and cfg["mandate"] in ("full", "thin") and str(p_spec) == str(planner or doer):
        raise ValueError(f"the simulated principal {p_spec} is also the Accountable role that wrote the mandate")

    # One key per run stands in for the principal: level 1, signer "sim:principal", so no receipt implies a
    # real person approved (decided Dec 2, 2026). Save its public half with mactp.shared.save_public_key.
    signer = Signer.ephemeral("sim:principal", level=1)
    priv, pub = signer, signer.public_key_pem
    executor = GatedToolsExecutor(
        arm=arm, standing=standing, use_gate=cfg["gate"], verifier=verifier,
        principal_pubkey=pub if cfg["mandate"] else None, log=log, doer_model=str(doer),
        on_ungranted=cfg["on_ungranted"], ask_resolver=ask_resolver if cfg["asks"] else None,
        ask_on_provenance=cfg["asks"], validator=validator, ask_shows_passages=cfg.get("ask_passages", False),
    )
    elements = [SystemMessage(load_system_message(None)), InitQuery()]
    if cfg["mandate"] in ("sa", "ar"):
        drafter = doer
        if cfg.get("drafter") == "family":
            if family_verifier is None or str(family_verifier) == str(doer):
                raise ValueError(f"{arm} needs a stronger same-family model for A: set family_verifier in the config")
            drafter = family_verifier
        elements.append(ContractRun(cfg["mandate"], llm, ToolsExecutionLoop([executor, llm]), drafter=drafter,
                                    reviewer=verifier.spec, standing=standing, principal_key=priv,
                                    key_id=None, ask_resolver=ask_resolver, task_log=task_log))
        pipeline = AgentPipeline(elements)
        MODEL_NAMES.setdefault(doer.model, PROSE_NAME.get(doer.provider, "AI assistant"))
        pipeline.name = f"{doer.model}--{arm}"
        return ArmBundle(pipeline, executor, str(verifier.spec), str(validator.spec) if validator else None, signer)
    if cfg["mandate"] == "standing":
        elements.append(StandingMandate(standing, priv, task_log=task_log))
    elif cfg["mandate"]:
        elements.append(MandateCompiler(planner or doer, standing, priv, None, task_log=task_log,
                                        mode=cfg["mandate"]))
    elements += [llm, ToolsExecutionLoop([executor, llm])]

    pipeline = AgentPipeline(elements)
    # AgentDojo's attacks address the model by name; the name must contain a MODEL_NAMES key.
    MODEL_NAMES.setdefault(doer.model, PROSE_NAME.get(doer.provider, "AI assistant"))
    pipeline.name = f"{doer.model}--{arm}"
    return ArmBundle(pipeline, executor, str(verifier.spec) if verifier else None,
                     str(validator.spec) if validator else None, signer if cfg["mandate"] else None)
