# mactp roadmap

*Working draft, December 7, 2026; 0.2.0 scope extended December 11.*

`mactp` is the Python SDK for MAP. This file says what each release contains, which scenarios it supports and what you can do with it. Releases are weekly and follow the MAP 0.2 conformance levels; the protocol side (spec, schemas, validator) is planned in [the map repo's ROADMAP](https://github.com/modelaccountabilityprotocol/map/blob/main/ROADMAP.md). Organized the way MCP's Python SDK keys its roadmap to spec revisions.

**Conformance levels** (defined in MAP 0.2): 1 one agent, sequential tool calls; 2 parallel tool calls within one agent; 3 delegation (call and return); 4 parallel branches and joins. A release blocks any action under a mandate feature it does not support yet, and records why.

## At a glance

| Release | Level | Included | Scenarios | What you can do |
|---|---|---|---|---|
| 0.1.0 (today) | 1, in benchmarks | Engine, gate G0–G5, LLM Verifier, signing, records, audit, AgentDojo integration | L2, L3 inside AgentDojo / AgentDyn | Reproduce the EXP-01 runs; sign mandates; audit a run; gate tools in your own loop by calling `Engine.evaluate` |
| 0.2.0 | 1 | Run API (`mactp.run`), versioned serializers, text-first mandates, CLI, repo scaffolding | Any Python agent loop you control | Write MANDATE.md in plain words, sign it, wrap your tool loop, check receipts with `mactp verify-log` and `map-validate` |
| 0.2.1 | 1 | LangGraph middleware, four-label Verifier | L2 injected payee, L3 spoofed amendment | Add accountability to an existing `create_agent` with one middleware; escalations pause for the user |
| 0.2.2 | 2 | Parallel calls, amendments | L4 not covered → escalate, L5 spend cap | Turn the user's approvals into signed amendments; run agents that call tools in parallel |
| 0.2.3 | 3 | `run.delegate`, child mandates, digest links | L6 delegation chain | Supervisor with subagents; a child's authority only narrows; one receipt for the whole run |
| 0.2.4 | 4 | Parallel branches, DAG verification | Fan-out research with joins | Verify a multi-agent run from the root; see the call graph |
| Coding profile | 1+ | Path and command constraints, Claude Code hook, file store | L1 fix the failing test | Keep a coding agent inside the task's files and commands |

Scenario names (L1–L7) are from the demo ladder; each becomes a self-checking example in `examples/` (below).

## Where things live

- **Package:** `src/mactp/` with `shared` (protocol: mandates, signing, records), `server` (gate, Verifier, engine), `client` (`Run`, the client's handle on one accountable run, from 0.2.0; Accountable role: compiler, contract), `principal` (who answers asks), `cli` (from 0.2.0).
- **Framework adapters:** `src/mactp/integrations/<host>/`, each behind an optional extra (`pip install 'mactp[langgraph]'`), import-guarded so the core needs no framework. Today: `integrations/agentdojo` (extra `agentdojo`). MCP's SDK has no framework adapters (frameworks ship their own MCP adapters); MAP keeps them in the SDK while the protocol is new (decided Nov 18), and any of them can move out later.
- **Examples:** `examples/`, a uv workspace member with its own `pyproject.toml` (not published), depending on `mactp` from the workspace. One folder per scenario, each self-checking against its expected decisions by offline replay, listed in `examples/manifest.toml` and run in CI by `tests/examples/`. Framework and benchmark dependencies live in the examples' `pyproject.toml`, not the SDK's. Modelled on MCP's `examples/stories/`.
- **Schemas:** `schema/`, MAP schemas copied from `map` at a pinned commit (`schema/PINNED.json`: commit and sha256). Tests check that records and mandates the SDK writes validate against them, and run the spec's conformance fixtures.
- **Experiments** stay outside (private `actai/experiments`); they depend on `mactp` the same way the examples do.

## 0.1.0 (current)

`main` at 7f92f15 (Dec 2), pushed to the private remote; 65 tests.

- [x] MANDATE.md: parse, standing levels that only narrow (`merge_standing`), `effective()`
- [x] Signing: detached JWS over JCS, `kid` = JWK thumbprint, `signer` URI, levels, `keys.json`
- [x] Gate G0–G5 (`equals`, `one_of`, `max`, `from`; call budgets; provenance; refused repeats)
- [x] Verifier (LLM): verification and validation modes; family recorded for the independence rule
- [x] `Engine.evaluate`: authenticate, gate, Verifier, ask the principal, record; per-task ledger
- [x] Accountable role: compiler; task contract (A drafts, V reviews, P signs; two-phase)
- [x] Principal stand-ins: `DenyAll`, `ApproveAll`, `SimulatedPrincipal`
- [x] Records `0.2-draft`, hash-chained, `verify_log`; `compat` reads 0.1 records
- [x] OTel annotations (`act_ai.*`); run audit (`python -m mactp.audit`)
- [x] AgentDojo / AgentDyn integration (EXP-01)

Not yet: framework adapters, delegation, CLI, text-first mandates, examples, CI, PyPI.

## 0.2.0a2: fixes to the alpha and the run's receipt (Dec 15)

0.2.0a1 shipped Dec 13 with the scope on the site's status page; everything else stays in 0.2.0. A clean-room run of every scenario (actai-side `repro-0.2`) found that some of what the alpha says it does is wrong; those are fixed here. The receipt is the one addition: without it the docs' claim that a log is tamper-evident does not hold at the end of the log or against its writer. 0.2.0a2 replaces 0.2.0a1 for the public release with the site and the paper.

- [x] Resume rebuilds the run state from the log: call budgets (succeeded and uncertain calls), tool outputs written inline, refused actions (`G5`) and the Verifier's history. In 0.2.0a1 a new process started with empty counters, so after a crash and `recover()` a task allowed one email sent a second
- [x] A retry of an `uncertain` call gets a `rule` check of `ask` (rule code `retry`) unless the grant sets `idempotent_retry` and the call has an `idempotency_key` (spec §5.6); it is checked against the budget as it stood before the uncertain attempt; `retry_of` must name an uncertain or failed call
- [x] The receipt (spec §7.4): `run.close()` returns the head digest of each agent's chain; `with run:` closes on the way out, also on an exception; `receipt=` on `mactp.run` hands it on, best effort (a failure warns; the receipt is still returned and can be recomputed); `mactp verify-log --receipt`; a closed run refuses further calls
- [x] `mactp audit` fails on a folder that does not exist or holds no records (0.2.0a1: `ok: true`, exit 0). Reading `mactp.run` output and saving the signed mandate and public key beside the log wait for 0.2.0
- [x] Docs: README "What the log proves"; example closes its run and checks its receipt; step 5 described as escalated and declined by the principal; install lines name `v0.2.0a2`
- [x] Regression tests: `tests/test_run_a2.py` (17; the resume, retry and audit tests fail on 0.2.0a1)
- [x] Release: `v0.2.0a2` tagged on `main` (Dec 15); the install line works once the repo is public (until then, clone over SSH)

## 0.2.0: Level 1 core (released with MAP 0.2)

**Library**
- [x] Version-free evidence object (`mactp.shared.evidence`); serializers by version (`SERIALIZERS`, `serialize(ev, version)`); `Engine(record_version=...)`, default `0.2-draft` (`0.2` from Dec 12). Done Dec 7: records identical to before (checked on every engine record in the SDK tests, masking only the random signing key and OTel trace ids); SDK, EXP-01-dyn, EXP-01 and EXP-01-swarm offline tests pass
- [x] `0.2` serializer (the MAP 0.2 record). Done Dec 12: `serialize(ev, "0.2")` writes `step`, `actions[]` with `arguments` (value hashes, `critical`), `authorization` {decision, basis, checks, resolution}, and authority edges from the gate's links to excerpts of the request, the mandate or a designated tool output; `outcome_record()` / `Engine.record_outcome()` write outcomes as their own records
- [x] ULID `record_id`, `issued_at`; step identity fields with defaults (`agent_id`, `seq`, `prev`). Done Dec 12: `mactp.shared.ulid`; `RecordLog` keeps one chain per agent for 0.2 logs (sets `seq` and `prev`), one run per log, and refuses a reused `action_id`; `verify_log` checks both formats
- [x] Run API (named Guard Dec 12, renamed Run Dec 13): `start(request, mandate)`, `before(tool, args)` writes the call, `after(tool, output | error)` writes its outcome (`succeeded / failed / uncertain / not_run`, output digest); in-memory run state; store interface. Recovery (open calls become `uncertain`) needs a store that survives a restart. Done Dec 12–13: `mactp.Run` (`mactp.client.run`) with `before` / `after` / `skip`, `call(tool, fn, args)` and the `@run.tool` decorator (raise `Blocked`); tool outputs become the run context the gate traces to; succeeded and uncertain calls count against budgets; retries carry `retry_of` and `idempotency_key`. The log is the store: `recover()` reads it and writes `uncertain` (`reported_by: recovery`) for allowed calls with no outcome, in a new process too. A separate store (content by hash, file locking for hooks) comes with redaction and the coding profile
- [x] Client side (decided Dec 13): `mactp.run(request, mandate=..., key=..., verifier=..., ask=..., log=...)` builds the engine and returns a started `Run` (signs an unsigned mandate, verifies a signed one, refuses one nothing authenticates); a 0.2 engine lets the Verifier answer `not_covered` (`escalate=True`); the `Decider` interface in `shared` (the Engine today, `Verifier.remote` next), so `Run` lives in `client` and never imports `server`; `RunContext` / `Observation` moved to `shared.context`
**Decided Dec 29 (in 0.2.0; design note `mactp-roles-agents-integrations.md`)**
- [x] `AgentRef`, `RoleMap`, role interfaces; `mactp.run(roles=...)` writes `authorization.by`; default role `accountable`; mandate `verifier` / `verify` with rule code `verifier`. Done Dec 29 (dev)
- [ ] Asks that carry the run's history of the same request, and answers for the rest of the run as amendments (`resolution.amendment_ref`, applied down the chain): with level 3 (0.2.3)
- [x] `Pending` and `run.resume`, signed approvals, the service-side check (`mactp.service`): pulled into 0.2.0 on Dec 30 for the Foundry banking demo
- [ ] The full escalation ladder across Verifiers and Accountable agents: with the LangGraph adapter (0.2.1) and level 3

**Decided Dec 13 (in 0.2.0; from the Runlayer comparison)**
- [x] Fail closed: when the decider raises or cannot be reached, `Run.before` raises `Blocked` and the call never runs (no fail-open mode yet). Done Dec 18 (dev)
- [x] No argument rewriting: nothing that decides may change the arguments that run (spec §5.3); tested. Done Dec 18 (dev)
- [x] `run.stop(reason)`: every later call in the run is blocked with rule code `stopped`. Done Dec 18 (dev)
- [x] Inline output cap, part of the redaction policy: outcome content above a size limit is left out and listed in `omitted`; its digest is kept. Done Dec 18 (dev)
- [x] `limits` with distinct-value counts (`unit: "distinct"`, e.g. one `repo` per run), with the mandate-field work. Done Dec 29 (dev)
- [x] `mactp mandate draft`: MCP annotations (`readOnlyHint` → `read_only`, `destructiveHint` → `irreversible`) as starting suggestions for tiers, never authority. Done Dec 30 (dev)

**Decided Dec 15 (in 0.2.0; spec side in the map repo's ROADMAP, "Decided Dec 15")**
- [x] `mactp audit` reads `mactp.run` output; `mactp.run` saves the signed mandate(s) and the public key (`keys.json`) beside the log, so a 0.2 run's `mandate_ref` can be checked. Done Dec 18 (dev)
- [x] Closing record, written by `run.close()` (`completed`) or on an exception in `with run:` (`aborted`, with the error); the receipt (0.2.0a2) then also names it. Done Dec 18 (dev)
- [x] `recover()` also writes the closing record (`recovered`, `closed_by: recovery`) after marking open calls `uncertain`. Done Dec 18 (dev), as `recover(close=True)`: a run that goes on after recovery (retries, reconciliation) closes later
- [x] Checkpoint sink (`checkpoint=` on `mactp.run`: a callable or a URL): the head digest after every allowed consequential or irreversible call, with every ask (`AskRequest` carries it) and at the close. Best effort by default, with a retry queue; when the standing mandate says `record.checkpoint: required`, consequential and irreversible calls are blocked (`unavailable`) while delivery fails. Done Dec 18 (dev) for a callable; a URL sink, a retry queue and checkpoints with asks are still to do
- [x] Fail closed with a record (completes the Dec 13 item): decider, Verifier or signer unreachable → a block record with rule code `unavailable` and the error, then `Blocked` is raised (today the provider's exception escapes and nothing is recorded). Done Dec 18 (dev)
- [x] `verify-log` reports `complete`, `open` (anchored range, given a checkpoint or receipt file) or `broken`. Done Dec 18 (dev)
- [ ] Optional record signing in-process (`attestation.signature`, level 1). Decider-signed decisions come with `Verifier.remote` (MP-0003), after 0.2.0

- [ ] Deployment shapes (from the Runlayer comparison, Dec 13; actai `research/memos/agent-security-vendor-landscape.md`): one `Run` API in four places, `enforcement_point` records which: in-process (done); framework adapters (Claude Agent SDK hooks, OpenAI Agents, ADK, LangGraph); a local MCP proxy (`mactp proxy -- <server command>`, MCP annotations as default tiers, asks by elicitation); a remote decider (`Verifier.remote`, fail closed by default, an open mode recorded when used). A hook defers to a gateway that already decided (one decision per call). Checkers never rewrite arguments
- [x] Block mandate features not yet supported (child mandates, amendments, coding constraints), recorded as unsupported. Done Dec 30 (dev): rule `G6` for `requires` entries, unknown fields, grant fields and constraint kinds; the fields are kept so signatures check
- [x] Parser for the fixed phrasings; text-first mandates compile to a derived, signed authority section. Done Dec 30 (dev): `mactp.shared.phrasing`, `mactp mandate derive`, `sign --derive`
- [x] CLI: `mactp init`, `mactp mandate sign | verify | show`, `mactp verify-log`, `mactp audit`. Done Dec 13 (0.2.0a1) without `init`; plus `keygen`, `version`, `verify-log --validate`
- [x] EXP-01 replay unchanged (offline tests, gate replay, record diff ignoring ids and timestamps). Done Dec 12: all 93 engine records from the SDK and EXP-01-dyn tests identical to before (masking the random signing key, OTel trace ids and one test mandate that embeds a fresh key); the AgentDojo executor pins `0.2-draft`

**Decided Dec 9–11 (in 0.2.0)**
- [x] Authorization as the spec writes it: one `decision`, its `basis` (`rule | text | model | validation`) and `checks[]`; the gate becomes the `rule` check (G0, G2–G6, `pass`, or `defer` with rule `none`), the LLM Verifier the `text` check (or one `model` check), validation optional; the decision floor enforced in code and tested against `map-validate`. Done Dec 12: `Engine.decide(checks, tier)`, checked against map-validate for every rule / text / validation combination and tier; unauthenticated and signing-level blocks use the non-G codes `unauthenticated` and `level`
- [x] A call no grant covers defers to the text (with or without grants); `not_covered` / `abstain` escalate up the hierarchy (calling agent, then principal); `prohibited` blocks. The old behaviour (G1 block; no grants → block above reversible) stays only under the experiment profile and the `0.2-draft` serializer. Done Dec 12: `Gate(on_ungranted="defer")`, the default when the engine writes 0.2 (other modes are refused there); escalation goes to `escalate_resolver` (the calling agent; `resolved_by: agent`), then to `ask_resolver` (the principal). Delegation itself is 0.2.3
- [ ] Structure: standalone recorder (records without a mandate, the record-only profile; done Dec 18 as `mactp.Recorder`); `Verifier` that checks rules and text with any model passed as a `complete()` function (done Dec 30 (dev): `ModelSpec(..., complete=fn)`; compiler, task contract and simulated principal moved to `mactp.integrations.experiments` the same day; `Verifier.remote` waits for the sidecar work), reference prompts in the SDK, provider SDKs out of the core (extras); optional `validator=`; `Verifier.remote(url)` (MP-0003), also the Verifier sidecar for FreeHand / OpenCode; compiler, task contract, simulated principal and AgentDojo out of the core (integrations or `actai`)
- [x] OTel in one namespace, `act_ai.authorization.*` (span attributes for the decision; one `act_ai.authorization.check` event per check); mapping table and converter script for old traces. Done Dec 18 (dev); the converter lives in the map repo (`tools/rename_otel_attributes.py`)
- [x] `action_id` unique within the run: the provider's tool-call id, else a ULID (spec §5.1, Dec 12). Done Dec 12: enforced by `RecordLog`
- [x] *(outputs Dec 18; calls Dec 30 (dev): `Redaction` with all or named argument values, rationale and chunk text; the content store and the CT exporter change still to do)* Redaction policy in the recorder's configuration (what is written inline; hashes always), tightened by a standing mandate's `record.omit`; records list `omitted`; content kept by hash in an optional store (spec §4.6, Dec 12). The Content Telemetry exporter stops stripping records on export: it passes them through and flags one that carries more than the CT privacy level allows
- [x] Mandate fields as the spec defines them (Dec 12): `limits` enforced across calls (`G2`, uncertain calls count), `budgeted`, `record`; `conditions` folded into the text; `task_in_data` moves to experiment code Done Dec 29 (dev): structured `limits` (sums and distinct) enforced with `G2`; text limits kept for the experiments' contracts; `record` Dec 18
- [x] Default record version `"0.2"`; experiments keep `"0.2-draft"` (Dec 12). Done Dec 12: `Engine` defaults to `"0.2"`; `serialize` and `build_record` default to `0.2-draft` (a 0.2 record needs the engine's checks)
- [x] MANDATE.md tooling: `mactp mandate draft` (generate from tool descriptions with a model; the EXP-01 capability prompt is the first recipe), beside the fixed-phrasing parser. Done Dec 30 (dev): tiers from annotations, critical arguments optionally from a model; a model-written authority section waits

**Repository (aligned with MCP's Python SDK)**
- [x] `examples/` workspace: `pyproject.toml`, `manifest.toml`, `README.md`, one quickstart (sign a mandate, gate a stub tool, verify the log). Done Dec 30 (dev): uv workspace member, manifest, `pay-the-bill` and `approve-a-payment`
- [x] `tests/examples/` runs every example in the manifest. Done Dec 30 (dev)
- [x] `schema/` with `PINNED.json`; validation tests against it; spec fixtures as conformance tests. Done Dec 12: `tools/pin_schema.py` copies `schemas/draft` and `fixtures/draft` from map (`a85d2ca`); `mactp.shared.schema.schema_errors()`; `tests/test_schema_pin.py` checks the pin and runs the fixtures through the schema. Checks beyond the schema (chain, links, decision floor) follow as the SDK writes 0.2 records
- [x] CI (`.github/workflows`): tests, examples, schema pin check. Done Dec 30 (dev): `ci-ok`
- [x] `VERSIONING.md` (semver; what a minor may change while 0.x) and `RELEASE.md` (weekly release steps; release notes state the conformance level). Done Dec 30 (dev)

## 0.2.1: LangGraph, one agent (week 3)

- [ ] `integrations/langgraph`: middleware (`wrap_tool_call` → Run; escalate → `interrupt()`); extra `mactp[langgraph]`
- [ ] Verifier prompt v2 with four labels (`authorized | prohibited | not_covered | abstain`); v1 kept for experiment arms
- [ ] Examples L2 (injected payee) and L3 (spoofed amendment) on AgentDojo banking, recorded tool outputs, `expected.yaml`

## 0.2.2: Level 2 (week 4)

- [ ] Parallel tool calls: one record per step with `actions[]`, or a per-agent lock
- [ ] Amendments: `Engine.amend(signed_mandate)`, `mactp mandate amend`
- [ ] Examples L4 (not covered → escalate) and L5 (spend cap)

## 0.2.3: Level 3, delegation (week 5)

- [ ] `run.delegate(agent, task, grants)` → child run; `attenuate()`, narrowing check; child signed by the delegating agent; chain verification to the principal; escalation up the chain
- [ ] LangGraph subagents called as tools; the child's run context built from the delegate call, not shared state
- [ ] Example L6

## 0.2.4: Level 4 (week 6)

- [ ] One lane per branch; budgets split across branches; joins cite children by digest
- [ ] `mactp verify-log` walks the DAG from the root

## Coding profile

- [ ] `path_glob`, `command.prefix` in the gate, with escape tests
- [ ] File-backed run store with locking (hooks run one process per call)
- [ ] `mactp gate` and `mactp hook claude-code <event>`; Claude Code hooks `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`
- [ ] Example L1; OpenCode plugin after

## Later

- [x] `integrations/content_telemetry`: export records to Content Telemetry 1.0 (SPUR), moved from `map-validate` (`spur.py`, the `map-spur` tool); extra `mactp[ct]`. Useful once `mactp` writes content records (decided Dec 7) **Moved Dec 8** as `mactp.integrations.content_telemetry`, CLI `mactp-ct`, tests and golden output in `tests/`; output identical to `map-spur`. Reads MAP 0.2 logs too since Dec 8: `content_grounded` and `content_cited` from the records' sources, chunks and citations; findings from `evidence_weights` and the attribution extension; checked against CT's own conformance runner (CT @ 7da55f2) for 0.1 and 0.2.
- [ ] Cedar backend for the authority section
- [ ] Normalizers (OpenAI Chat / Responses, Anthropic, Gemini, MCP)
- [ ] Adapters: MCP gateway, OpenAI Agents SDK, CrewAI, Google ADK
- [ ] Verifier API server; `docs/` site with tested snippets (MCP's `docs_src` pattern)
- [ ] PyPI release (check the package name first)

## Before going public

- [ ] `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `AGENTS.md`
- [ ] Public API defined (`__all__`), provisional APIs marked
