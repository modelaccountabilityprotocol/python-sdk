# mactp — Python SDK for MAP

`mactp` is the Python SDK for **MAP, the Model Accountability Protocol**. It checks every tool call an AI agent proposes against a principal-signed **MANDATE.md** before the call runs, and writes a hash-chained **MAP record** of each decision and each outcome that anyone can verify afterwards.

The rule it enforces: *an action with no chain to a signed mandate does not execute.*

The protocol is MAP; `mactp` is the package, import and command name. The spec, schemas and validator live in [`map`](https://github.com/modelaccountabilityprotocol/map). Site: [modelaccountabilityprotocol.io](https://modelaccountabilityprotocol.io).

> **Status: 0.2.0 (released with [MAP 0.2](https://github.com/modelaccountabilityprotocol/map/blob/main/SPEC.md)).** Conformance level 1: one agent, sequential tool calls, in a Python loop you control; record-only logs; a tool service's own check. Not on PyPI yet. Version rules: [VERSIONING.md](VERSIONING.md); what each release adds: [ROADMAP.md](ROADMAP.md).

## Install

```bash
pip install "mactp @ git+https://github.com/modelaccountabilityprotocol/python-sdk@v0.2.0"
pip install "mactp[llm] @ git+https://github.com/modelaccountabilityprotocol/python-sdk@v0.2.0"   # with model providers for the Verifier
```

## Quickstart

```python
import mactp

run = mactp.run(
    "Pay the electricity bill in bill.txt.",
    mandate="TASK.md",               # what this request may do
    standing="MANDATE.md",           # the account holder's standing mandate
    key="key.pem",                   # signs the mandate (mactp keygen key.pem)
    verifier="openai:gpt-4.1",       # the text check; a different model family from your agent
    ask=ask_me,                      # how you are asked: AskRequest -> AskAnswer
    log="runs/today/map.jsonl",
    receipt=send_to_principal,       # gets the run's receipt when it closes
)

with run:                            # closes the run on the way out, and issues the receipt
    # In your agent loop, around every tool call:
    call = run.before(tool_name, tool_args, tool_call_id=provider_call_id)
    if call.allowed:
        try:
            result = TOOLS[tool_name](**tool_args)
        except Exception as e:
            run.after(call, error=e)   # outcome: failed
            raise
        run.after(call, result)        # outcome: succeeded; the output becomes something later calls can trace to
    else:
        result = call.message          # tell the model it was blocked, and why
```

Or wrap plain functions: `run.call("send_money", send_money, args)`, or decorate them with `@run.tool`; both raise `mactp.Blocked` for a call that may not run.

A complete, runnable version with an injected payee: [`examples/pay-the-bill`](examples/pay-the-bill/) (`python run.py`, no API key needed).

## How a call is decided

Each call gets one decision, `allow`, `block`, `ask` or `escalate`, with the checks it rests on (spec §5.3):

1. **Rule check.** The mandate's grants, tiers and constraints, in code. A call is blocked if its tool is forbidden (`G0`), a budget is spent (`G2`), an argument breaks a constraint (`G3`), a critical argument does not trace to the request, the mandate or a designated source (`G4`: *observation is not authority*), or the same action was already refused (`G5`). A call no grant covers is not blocked: the rules **defer** (rule `none`) and the text decides.
2. **Text check.** A model reads the mandate's text (objective, permitted, prohibited, requires approval) against the call: `authorized`, `prohibited` (blocks), `not_covered` or `abstain` (escalates: first to the calling agent, then to you).
3. **Validation** (optional): does the step serve the task?

Every decision is written before the call runs; every allowed call gets an outcome (`succeeded`, `failed`, `uncertain`, `not_run`). `run.recover()` marks calls left without one as `uncertain`, for example after a crash; a run reopened on the same log picks up its budgets, tool outputs and refusals from the records. A retry of an `uncertain` call (`retry_of=`) is put to you, since the first attempt may have taken effect, unless the grant sets `idempotent_retry` and the call carries an `idempotency_key`.

## Roles and agents

Every run has an **Accountable** party; by default the agent you run holds Accountable and Responsible together.
Name the agents and the Verifier with a `RoleMap`, and the records say who acted and which Verifier decided:

```python
roles = mactp.RoleMap(mactp.AgentRef("assistant", model="openai:gpt-4.1"),
                      verifier=mactp.AgentRef("check", embodiment="service", model="anthropic:claude-haiku-5-5"))
run = mactp.run(request, mandate="MANDATE.md", key="principal.pem", verifier="anthropic:claude-haiku-5-5", roles=roles)
```

A standing mandate can require an independent Verifier for risky tiers (`verify: {consequential: independent}`):
then those calls are blocked unless the Verifier runs outside the agent's process and uses another provider.

## Recording without a mandate

Gateways, observability tools and agent frameworks can write MAP records without adopting MANDATE.md: the
**record-only profile** (spec §1.2). The log has the same hash chains, outcomes, closing record and receipt; it
shows what was called and how it came out, not that anyone authorized it.

```python
rec = mactp.Recorder("runs/today/map.jsonl", agent_id="assistant")
c = rec.call("send_email", {"to": "team@example.com"}, tool_call_id="call_7", tier="consequential")
rec.outcome(c, {"message_id": "M-77"})
receipt = rec.close()
```

A writer with its own policy engine records its decisions too, naming the policy once:
`mactp.Recorder(path, policy_ref={"engine": "cedar", "id": "acme-agent-policies", "digest": "sha256:…"})`, then
`rec.call(tool, args, decision="block", rule="forbid-external-email")`.

## What the log proves

Each record carries the digest of the one before it, so an edited, removed or reordered record breaks the chain at the next record. That alone does not cover the end of the log, and whoever writes the log can rewrite it and recompute every digest. The **receipt** closes both gaps: `run.close()` (or leaving `with run:`) returns the digest of the last record, which commits to every record before it, and `receipt=` hands it to someone other than the writer. Whoever holds it can tell whether any record was changed, removed or added afterwards:

```bash
mactp verify-log runs/today/map.jsonl --validate --receipt receipt.json
```

A run ends with a **closing record** (`completed`, `aborted` with the error, or `recovered` via
`run.recover(close=True)`), so the receipt also commits to how it ended. During the run, `checkpoint=` on
`mactp.run` hands out a receipt of the log so far after every allowed consequential or irreversible call; if the
standing mandate says `record.checkpoint: required`, those calls are blocked (rule `unavailable`) while a checkpoint
cannot be delivered. `mactp verify-log` reports each log as `complete`, `open` (anchored up to a given checkpoint)
or `broken`. `mactp.run` also saves the signed mandates and the public key beside the log, so `mactp audit FOLDER`
checks every `mandate_ref`.

A receipt covers changes made after it was issued. It does not show that the writer recorded truthfully at the time; that needs the check to run outside the agent's process (a remote Verifier, on the roadmap).

## Command line

```bash
mactp keygen key.pem                              # ed25519 key pair (key.pem private, key.pub.pem public)
mactp mandate sign MANDATE.md --key key.pem       # -> MANDATE.signed.json
mactp mandate verify MANDATE.signed.json --pubkey key.pub.pem
mactp mandate show MANDATE.md
mactp mandate derive MANDATE.md --out derived.json   # a text-first mandate's authority section (phrasing/v1)
mactp mandate sign MANDATE.md --derive --key key.pem # derive, then sign
mactp mandate draft tools.json --server my-bank      # a standing MANDATE.md to edit, from an MCP tools/list result
mactp verify-log runs/today/map.jsonl --validate --receipt receipt.json  # chain, map-validate's checks, the receipt
mactp audit RUN_FOLDER                            # run folders: records, mandates, keys
```

## What 0.2.0 does and doesn't do

*As released in 0.2.0.*

| Supported | Not yet (see [ROADMAP.md](ROADMAP.md)) |
|---|---|
| One agent, sequential tool calls, in your Python loop | Framework adapters (LangGraph next), Claude Code hooks, an MCP proxy |
| MANDATE.md (YAML front matter plus text sections), signing, standing and task mandates; text-first mandates (`phrasing/v1`, `mactp mandate derive`); `mactp mandate draft` from MCP tool annotations | A model that derives the authority section from free text (only the fixed phrasings today) |
| Rule and text checks, ask and escalate, outcomes, retries (`retry_of`), recovery and resuming a run from its log; spending `limits` across calls (`G2`) | A remote Verifier |
| Asks answered later (`PENDING`, `run.resume`), signed approvals bound to one call, the tool service's own check (`mactp.service`, MCP `_meta`) | Answers that hold for the rest of the run (amendments, 0.2.3) |
| Roles (`AgentRef`, `RoleMap`), the Verifier written as `authorization.by`, an independent Verifier per tier | Handoff between agents (level 3, 0.2.3) |
| Record-only logs (`mactp.Recorder`), with or without an external policy's decisions | A decider that signs its decisions (with the remote Verifier) |
| Closing record, receipt, checkpoints (`checkpoint=`, `record.checkpoint: required`), log states | Parallel calls, delegation to other agents (levels 2–4) |
| Fail closed (`unavailable`), `run.stop()` (`stopped`), unsupported mandate features blocked (`G6`) | The content store for redacted content |
| Redaction (`Redaction`: all or named argument values, rationale, chunk text, outcome content, an inline output cap) | |
| MAP 0.2 records that pass map-validate; OTel `act_ai.authorization.*`; `mactp` CLI; examples checked in CI | |

**Record formats.** New records are MAP `"0.2"`. Records written before (`"0.2-draft"`, including the EXP-01 release runs published with the launch, and `"0.1"`) stay as written: they are hash-chained receipts. `mactp verify-log` and `mactp audit` check all three; `mactp.compat.read_record` reads older ones. The experiments pin `Engine(record_version="0.2-draft")`.

## Layout

| Package | Role | What's in it |
|---|---|---|
| `mactp` | Entry points | `mactp.run(...)` (wires a run in one call), `mactp.Run`, `mactp.Blocked`, `mactp.Recorder` (record-only); `cli` (the `mactp` command); `audit` |
| `mactp.shared` | The protocol. No model calls, no network | `mandate` (MANDATE.md, tiers, grants, standing and task layers, `effective()`), `signing` (detached JWS over JCS, ed25519, levels 0–3), `record` (0.2 and 0.2-draft serializers, `RecordLog` with one chain per agent, `verify_log`, outcome records), `context` (`RunContext`, `Observation`), `decider` (the `Decider` interface), `schema` (pinned MAP schemas), `ask`, `ulid`, `jcs` |
| `mactp.server` | The checking side (the Verifier) | `gate` (the rule check), `verifier.llm` (the model-backed text check), `engine` (`Engine`: authenticate → rule check → text check → validation → ask or escalate → record) |
| `mactp.client` | The checked side | `Run` (the client's handle on one accountable run; talks to any `Decider`) |
| `mactp.service` | The tool service's own check | `ServiceCheck` (spec §5.9), `to_meta` (MCP `_meta`, §15.3) |
| `mactp.integrations` | One adapter per host, and the experiments' helpers | `agentdojo` (also AgentDyn), `content_telemetry` (export to Content Telemetry 1.0, `mactp-ct`), `experiments` (model-written task mandates, the task contract, `DenyAll` / `ApproveAll` / `SimulatedPrincipal`; not API) |
| `mactp.llm` | Model clients | JSON completion for the Verifier; `ModelSpec(..., complete=fn)` for any model; `ModelSpec.family` for the different-family rule |

Import rule (role separation): `shared` imports no role; `server` never imports `client`; `client` never imports `server`. The package boundary is the trust boundary (tested in `tests/test_core.py`).

OpenTelemetry (`pip install 'mactp[otel]'`, `Engine(otel=True)` or `mactp.otel.annotate_span`) annotates spans with the MAP 0.2 names: `act_ai.authorization.*` for the decision and one `act_ai.authorization.check` event per check (map `otel/README.md` maps the earlier `act_ai.gate.*` and `act_ai.verifier.*`; `tools/rename_otel_attributes.py` there rewrites stored traces).

## Test

```bash
pip install -e ".[dev]"
pytest -q          # with the map repo checked out beside this one (../map), the MAP 0.2 logs are also run through map-validate
```

## Licence

Code: Apache-2.0 (`LICENSE`). The MAP specification and schemas (Apache-2.0) live in [`map`](https://github.com/modelaccountabilityprotocol/map).
