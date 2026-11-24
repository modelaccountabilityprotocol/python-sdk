# mactp — Python SDK for MAP

`mactp` is the Python SDK for **MAP, the Model Accountability Protocol**. It checks every action an AI agent proposes against a principal-signed **MANDATE.md**, and writes a hash-chained **MAP record** for each decision that anyone can verify afterwards.

The rule it enforces: *an action with no chain to a signed mandate does not execute.*

The protocol is MAP; `mactp` is the package, import and (later) command name. The spec, schemas and validator live in [`map-spec`](https://github.com/modelaccountabilityprotocol/map-spec). Site: [modelaccountabilityprotocol.io](https://modelaccountabilityprotocol.io).

> Status: 0.1.0, pre-release. APIs will change. Not yet on PyPI.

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

## Test

```bash
pytest -q
```

## Licence

Code: Apache-2.0 (`LICENSE`). The MAP specification text is CC-BY-4.0 and lives in `map-spec`.
