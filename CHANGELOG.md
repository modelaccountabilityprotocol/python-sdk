# Changelog

## 0.2.0 (unreleased, on `dev`)

Against map at the 0.2 release candidate (`feat/0.2-freeze`, `13f4ac3`, then `ff4d2d3` on Dec 29; schemas and fixtures re-pinned).

- **Roles and agents** (Dec 29; spec §3.2, §8.2, §10.5): `mactp.AgentRef` (one agent: `roles` `AR` by default, `A` or `R`; `embodiment`; `model`; an optional implementation) and `mactp.RoleMap` (the run's role matrix: the Accountable party is always present, Responsible defaults to it, the Verifier is its own entry). `mactp.run(..., roles=RoleMap(...))` writes the agent's id and role and the Verifier as `authorization.by` (`{verifier_id, embodiment}`). The role interfaces `Accountable`, `Principal` and `Verifier` (= `Decider`) in `mactp.shared.roles`.
- **Default role `accountable`** for `mactp.run` and `Recorder` (the experiments' `Engine` keeps `responsible`; their `0.2-draft` records are unchanged).
- **Independent Verifier per tier:** mandates read `verifier` (the Verifier they name; `mactp.run` refuses a `RoleMap` with another) and `verify` (`{tier: independent}`); a call of a listed tier is blocked with rule `verifier` unless the Verifier runs outside the agent's process, is not one of the run's agents and checks with a model from another provider (the declared model and the one the decider actually uses). Tests: `tests/test_roles.py`.
- **`limits` across calls** (spec §8.2, §8.5): structured entries `{tools, arg, max, unit}` are enforced before the call is decided, blocked with `G2` and a reason; sums, or distinct values with `unit: "distinct"`; uncertain calls count, failed and skipped ones don't; a retry of an uncertain call counts once; a resumed run rebuilds what was spent. Text limits (the experiments' task contracts) are unchanged and still go to the Verifier. Tests: `tests/test_limits.py`.

- **Record-only profile** (spec §1.2): `mactp.Recorder` writes calls and outcomes without a mandate, with hash chains, a closing record and a receipt; with `policy_ref` it also records an external policy's decisions (`decision=`, `rule=`). Several agents in one log (`agent=`). One log is one profile.
- **The end of a run** (§7.5): `run.close()` writes a closing record (`completed`); leaving `with run:` on an exception writes `aborted` with the error; `run.recover(close=True)` writes `recovered` (`closed_by: recovery`). The log refuses records after the close. Receipts now include the closing record.
- **Checkpoints**: `checkpoint=` on `mactp.run` / `Run` gets a receipt of the log so far after every allowed consequential or irreversible call (written, not yet run) and at the close. With `record.checkpoint: required` in the standing mandate, consequential and irreversible calls are blocked with rule `unavailable` while a checkpoint is undelivered. Mandates read `record` (`omit`, `checkpoint`); merged across levels, the stricter wins.
- **Log states**: `mactp verify-log` prints `log complete | open | broken` (`--receipt` takes a receipt or a checkpoint); `mactp.shared.record.log_state`, `verify_close`, `verify_checkpoint`.
- **Fail closed**: if the decider raises, the call is blocked and recorded with rule `unavailable` (`Engine.refuse`); `run.call` raises `Blocked`. **`run.stop(reason)`** blocks every later call (rule `stopped`). Tested: the arguments that run are the arguments recorded (§5.3).
- **Inline output cap**: outputs over `max_inline` characters (default 65,536) are left out with their digest kept; the record sets `redacted` and `omitted`. A standing mandate's `record.omit: [outcome_content]` keeps all outputs out.
- **`mactp.run` saves `mandates.jsonl` and `keys.json`** beside the log; `mactp audit FOLDER` reads a `mactp.run` folder and reports the log state.
- **OpenTelemetry in the 0.2 names**: `act_ai.authorization.{decision,basis,rule,resolution,resolved_by}`, `act_ai.authorization.check` events with `act_ai.check.*`, `act_ai.verifier.id`, `act_ai.handoff.target`, `act_ai.run.state`, `act_ai.action.outcome`; counters `act_ai.authorization.decisions` and `act_ai.check.results`; evaluation names `act_ai.check.{text,model,validation}`. `attributes_for` now reads 0.2 records (it read only 0.2-draft and 0.1); `check_events` added.
- Unchanged for experiments: every `0.2-draft` engine record in the SDK and EXP-01-dyn tests is identical to before.
- Tests: `tests/test_0_2_0.py` (16).

## 0.2.0a2 (Dec 2026), alpha

Fixes to 0.2.0a1 found by running every documented scenario in a clean folder, and the run's receipt. No other new features; the rest of 0.2.0 is unchanged on the roadmap.

- **Resuming a run from its log.** A `Run` opened on a log that already holds the run rebuilds what the checks need from the records: call budgets (succeeded and uncertain calls), tool outputs written inline, refused actions (`G5`) and the history the Verifier reads. In 0.2.0a1 a new process started with empty counters, so after a crash and `recover()` a task allowed one payment could make a second. `recover()` now counts the calls it marks `uncertain`.
- **Retries of uncertain calls** (spec §5.6). The rule check is `ask` (rule code `retry`) unless the grant sets `idempotent_retry` and the call carries an `idempotency_key`; the retry is checked against the budget as it stood before the uncertain attempt. `retry_of` must name a call whose outcome is `uncertain` or `failed` (`ValueError` otherwise). Grants read `idempotent_retry`.
- **The receipt** (spec §7.4). `run.close()` returns `{map_receipt, run_id, heads: [{agent_id, seq, digest}], issued_at}`, the digest of each agent's last record; `with mactp.run(...) as run:` closes on the way out, also on an exception; `receipt=` on `mactp.run` hands it on (best effort: a failure warns, the receipt is still returned). A closed run refuses further calls. `mactp verify-log LOG --receipt FILE` and `mactp.shared.record.verify_receipt` check a log against it: a changed last record, or records removed from or added to the end, fail.
- **`mactp audit`** fails on a folder that does not exist or holds no `map_records.jsonl` (0.2.0a1 reported `ok`). Logs written by `mactp.run` are checked with `mactp verify-log`.
- Docs: README "What the log proves"; the pay-the-bill example closes its run, writes `out/receipt.json` and checks the log against it; its table now says step 5 is escalated and declined by the principal.
- Tests: `tests/test_run_a2.py` (17), each failing on 0.2.0a1 where it covers a fix.

## 0.2.0a1 (Dec 13, 2026), alpha

First release that writes MAP 0.2 records (map `SPEC-0.2-draft.md`, schemas pinned at `a85d2ca`).

- **`mactp.run(...)`** returns a started **`Run`**: `before` (decide and write the call), `after` (write its outcome: `succeeded`, `failed`, `uncertain`), `skip` (`not_run`), `call` and `@run.tool` (raise `Blocked`), retries with `retry_of` and `idempotency_key`, `recover()` (open calls become `uncertain`, also after a crash).
- **One decision per call** with its `basis` and `checks`: the rule check (`pass`, `G0`, `G2`–`G5`, or `defer` with rule `none`), the text check (`authorized`, `prohibited`, `not_covered`, `abstain`), optional validation. A call no grant covers defers to the text; `not_covered` and `abstain` escalate to the calling agent (`escalate=`), then to the principal (`ask=`). The decision floor is checked against map-validate for every combination.
- **MAP 0.2 records**: ULID `record_id`, step identity, one hash chain per agent, `action_id` unique in the run, arguments with value hashes and authority edges to the excerpt each value came from, outcomes as their own records.
- **`mactp` command**: `keygen`, `mandate sign | verify | show`, `verify-log [--validate]`, `audit`, `version`.
- **`Decider` interface** (`mactp.shared.decider`): `Run` works with the in-process `Engine` now and a remote Verifier later.
- **Example**: `examples/pay-the-bill` (an injected payee is blocked, a recurring payment is asked, a forbidden call is blocked), run offline in the tests.
- **Unchanged for experiments**: `Engine(record_version="0.2-draft")` and the AgentDojo integration write exactly the records they wrote before (checked on every engine record in the SDK and EXP-01-dyn tests).

Not in this alpha: spending limits across calls, redaction policy, `run.stop`, framework adapters, delegation, a remote Verifier, OTel names for 0.2 records. See ROADMAP.md.
