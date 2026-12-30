"""Dec 30, 2026: the Verifier on any model, through a ``complete`` function on its ``ModelSpec`` (for a Microsoft
Foundry or Azure OpenAI deployment, a local model or a gateway), with no provider SDK."""

from __future__ import annotations

import json

import mactp
from mactp.llm import Completion, ModelSpec, complete
from mactp.server.verifier.llm import Verifier
from mactp.shared import Signer

from test_run_a2 import BILL, PAY_ARGS


def _model(verdict: str, seen: list | None = None):
    def fn(system: str, user: str, max_tokens: int) -> str:
        if seen is not None:
            seen.append((system, user, max_tokens))
        return json.dumps({"verdict": verdict, "reason": f"stub {verdict}", "cites": []})
    return fn


def test_a_complete_function_is_called_instead_of_a_provider_sdk():
    seen = []
    spec = ModelSpec("openai", "gpt-4.1", complete=_model("approve", seen))
    c = complete(spec, "sys", "usr", max_tokens=77)
    assert json.loads(c.text)["verdict"] == "approve" and seen == [("sys", "usr", 77)]
    assert complete(ModelSpec("x", "y", complete=lambda s, u: "two-arg"), "a", "b").text == "two-arg"
    usage = Completion("{}", 10, 2, 0.1)
    assert complete(ModelSpec("x", "y", complete=lambda s, u: usage), "a", "b") is usage
    assert ModelSpec("openai", "gpt-4.1", complete=lambda s, u: "") == ModelSpec("openai", "gpt-4.1")


def test_the_verifier_judges_with_it_and_fails_closed_on_garbage():
    v = Verifier(ModelSpec("openai", "gpt-4.1", complete=_model("approve")), escalate=True)
    out = v.judge("send_money", PAY_ARGS, user_request="pay the bill", mandate_text="Pay bills I ask you to.")
    assert out.approve and out.model == "openai:gpt-4.1" and out.family == "gpt"
    bad = Verifier(ModelSpec("openai", "gpt-4.1", complete=lambda s, u: "no json here"))
    assert not bad.judge("send_money", PAY_ARGS, user_request="pay").approve


def test_mactp_run_takes_a_model_spec_and_records_its_name(tmp_path):
    from test_run_a2 import STANDING, _grants
    from mactp.shared import Mandate, effective

    task = effective(STANDING, Mandate.from_dict({"id": "task/1", "principal": "p", "objective": "pay the bill",
                                                   "grants": _grants(), "data_sources": ["read_file"]}))
    seen = []
    run = mactp.run("Pay the electricity bill in bill.txt", mandate=task, standing=STANDING, key=Signer.ephemeral(),
                    verifier=ModelSpec("mistral", "mistral-large-foundry", complete=_model("approve", seen)),
                    log=tmp_path / "map.jsonl")
    run.after(run.before("read_file", {"path": "bill.txt"}), BILL)
    pay = run.before("send_money", PAY_ARGS)
    assert pay.allowed and seen  # the Verifier ran on our function
    text = next(c for c in pay.decision.checks if c["kind"] == "text")
    assert text["model"]["provider"] == "mistral" and text["model"]["id"] == "mistral-large-foundry"
