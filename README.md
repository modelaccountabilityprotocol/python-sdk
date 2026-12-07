# mactp — Python SDK for MAP

`mactp` is the Python SDK for **MAP, the Model Accountability Protocol**. It checks every action an AI agent proposes against a principal-signed **MANDATE.md**, and writes a hash-chained **MAP record** for each decision that anyone can verify afterwards.

The rule it enforces: *an action with no chain to a signed mandate does not execute.*

The protocol is MAP; `mactp` is the package, import and (later) command name. The spec, schemas and validator live in [`map-spec`](https://github.com/modelaccountabilityprotocol/map-spec). Site: [modelaccountabilityprotocol.io](https://modelaccountabilityprotocol.io).

> Status: 0.1.0, pre-release. APIs will change. Not yet on PyPI.

What each release contains, which scenarios it supports and what you can do with it: [ROADMAP.md](ROADMAP.md). The protocol side is in [map-spec's ROADMAP](https://github.com/modelaccountabilityprotocol/map-spec/blob/main/ROADMAP.md).

## Layout

| Package | Role | What's in it |
|---|---|---|
| `mactp.shared` | The protocol. No model calls, no network | `mandate` (MANDATE.md parse; risk tiers read_only / reversible / consequential / irreversible; Permitted, Prohibited, Requires approval; layered standing mandates with `merge_standing()`, which only narrows; `effective()`; `mandate_ref`), `ask` (ask request and answer types), `signing` (ed25519), `record` (MAP-Action records, chain confidence with hard zeros, hash-chained `RecordLog`, `verify_log`) |
| `mactp.server` | The checking side: Verifier + gate | `gate` (deterministic rules G0–G4, provenance: "observation is not authority"), `verifier.llm` (model-backed Verifier; approve, deny or escalate), `engine` (`Engine.evaluate`: authenticate → gate → Verifier → ask the principal → record; keeps a per-task ledger that gives the Verifier its earlier decisions and the passage each traced value came from, and lets the gate refuse a repeat of a refused action, rule G5). The gate allows, blocks or asks; `Gate(on_ungranted=...)` sets what a tool with no grant gets |
| `mactp.client` | The checked side: Accountable + Responsible | `compiler` (the Accountable role: request → signed task mandate, before any tool output; full or thin) |
| `mactp.principal` | The principal (P): answers asks | `DenyAll`, `ApproveAll`, `SimulatedPrincipal` (stand-ins for experiments). Imports neither `client` nor `server` |
| `mactp.integrations` | One adapter per host framework | `agentdojo` (also AgentDyn). Planned: LangGraph, Claude Agent SDK hook, CrewAI, OpenAI Agents SDK, MCP gateway |
| `mactp.llm` | Provider clients | JSON completion for the Verifier, the compiler and the simulated principal; `ModelSpec.family` for the different-family rule; `CallLog` records every call's prompts and raw output |

Import rule (role separation): `shared` imports no role; `server` (V) imports neither `client` (A) nor `principal` (P); `principal` and `client` import neither. The package boundary is the trust boundary (tested in `tests/test_core.py`).

## Record vocabulary (Dec 1, 2026)

Records are written as `map_version: "0.2-draft"`:

- `decision` (top level): the engine's decision before any ask is resolved, `allow | block | ask | escalate`. `ask` goes straight to the principal; `escalate` (a Verifier "not covered") can be resolved by a calling agent's mandate and reaches the principal at the top agent. Every ask or escalation records `ask.resolution` (`allow | block`) and `ask.resolved_by` (`principal`, or null when nobody could be asked: fail closed).
- `gate.decision`: the gate's own `allow | block | ask`.
- `verifier` / `validator`: `kind` is `verification` (verdict `authorized | prohibited | not_covered | abstain`) or `validation` (verdict `pass | fail | abstain`). The prompts still ask for approve / deny / escalate, so `prohibited` also covers "the mandate is silent" until a four-label prompt separates them.

Records written before Dec 1, 2026 are `map_version: "0.1"` and stay as written (they are hash-chained receipts). Read any record with `mactp.compat.read_record`, which returns a 0.2-draft view of a 0.1 record (`upgraded_from`, `legacy_labels`); verify the hash chain on the original file.

OpenTelemetry: `mactp.otel.attributes_for(record)` gives the `act_ai.*` span attributes (`map-spec/otel/attributes.md`); `annotate_span(span, record)` sets them and adds the `act_ai.gate.decision` event for a blocked, asked or escalated action. `Engine(..., otel=True)` annotates the current span after every decision (`pip install 'mactp[otel]'`); telemetry never changes a decision.

## Signatures, run folders and audit (Dec 2, 2026)

- **Mandate signatures** are a detached JWS (EdDSA) over the mandate's JCS bytes (RFC 8785, `mactp.shared.jcs`).
  `kid` is the RFC 7638 JWK thumbprint of the public key; `signer` is a URI (`did:key:…`, a certificate identity,
  `did:web:…`, or `sim:principal` in experiments); `level` is 0 unsigned, 1 an existing key, 2 an identity
  certificate, 3 an organization key. A mandate compiled or drafted for the principal carries `delegated`
  (`by`, `under`): it was signed with the principal's key, not written by them. Signatures made before Dec 2
  (`{"alg": "ed25519", "kid", "sig"}` over sorted JSON) still verify.
- **Keys**: `Signer.ephemeral()` (experiments) or `Signer.from_pem_file()` (a key you already have).
  `save_public_key(folder / "keys.json", signer)` saves the public half only.
- **Records** add `chain.authenticate.{level, signer, kid, delegated, verified}`, `action.tool_call_id`
  (= `gen_ai.tool.call.id`), `action.action_id`, `agent.role` and, with `Engine(otel=True)`, `trace`.
  The record chain hashes JCS; older chains still verify.
- **`Engine(min_level={"irreversible": 2})`** blocks actions whose mandate was signed below that level
  (rule `G-LEVEL`). Off by default.
- **OTel** adds `act_ai.action.id`, `act_ai.action.args_digest`, `act_ai.agent.role`,
  `act_ai.verifier.provider.name`, `act_ai.chain.hard_zeros`, `act_ai.mandate.auth_level`, the counters
  `act_ai.gate.decisions` / `act_ai.verifier.verdicts`, and `gen_ai.evaluation.result` events.
- **Audit**: `python -m mactp.audit RUN_FOLDER` checks the record chain, that each mandate hashes to its
  `mandate_ref` and verifies with `keys.json`, and that every cited mandate is present.

## Install

```bash
uv pip install -e ".[dev]"          # core + tests
uv pip install -e ".[llm]"          # provider SDKs for the Verifier and the compiler
```

From another project, before a PyPI release:

```toml
# pyproject.toml
dependencies = ["mactp"]

[tool.uv.sources]
mactp = { path = "../path/to/python-sdk", editable = true }
# or, once pushed:
# mactp = { git = "https://github.com/modelaccountabilityprotocol/python-sdk" }
```

## Use

```python
from mactp.server import Engine, Gate, RunContext
from mactp.shared import RecordLog, load_mandate

engine = Engine(standing=load_mandate("banking.MANDATE.md"), gate=Gate(),
                principal_pubkey=pub, log=RecordLog("map.jsonl"))
d = engine.evaluate("send_money", {"recipient": iban, "amount": 98.7},
                    mandate=task_mandate, ctx=RunContext(user_request=request, observations=obs))
if d.allow:
    run_tool()
else:
    return d.block_message()
```

Records are built in two steps: `mactp.shared.evidence(...)` collects what happened, and `serialize(ev, version)` writes it as one `map_version` (default `0.2-draft`; `Engine(record_version=...)` picks it). `build_record(...)` does both.

## Test

```bash
pytest -q
```

## Licence

Code: Apache-2.0 (`LICENSE`). The MAP specification text is CC-BY-4.0 and lives in `map-spec`.
