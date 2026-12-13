# Changelog

## 0.2.0a1 (Dec 13, 2026), alpha

First release that writes MAP 0.2 records (map-spec `SPEC-0.2-draft.md`, schemas pinned at `eba9224`).

- **`mactp.run(...)`** returns a started **`Run`**: `before` (decide and write the call), `after` (write its outcome: `succeeded`, `failed`, `uncertain`), `skip` (`not_run`), `call` and `@run.tool` (raise `Blocked`), retries with `retry_of` and `idempotency_key`, `recover()` (open calls become `uncertain`, also after a crash).
- **One decision per call** with its `basis` and `checks`: the rule check (`pass`, `G0`, `G2`–`G5`, or `defer` with rule `none`), the text check (`authorized`, `prohibited`, `not_covered`, `abstain`), optional validation. A call no grant covers defers to the text; `not_covered` and `abstain` escalate to the calling agent (`escalate=`), then to the principal (`ask=`). The decision floor is checked against map-validate for every combination.
- **MAP 0.2 records**: ULID `record_id`, step identity, one hash chain per agent, `action_id` unique in the run, arguments with value hashes and authority edges to the excerpt each value came from, outcomes as their own records.
- **`mactp` command**: `keygen`, `mandate sign | verify | show`, `verify-log [--validate]`, `audit`, `version`.
- **`Decider` interface** (`mactp.shared.decider`): `Run` works with the in-process `Engine` now and a remote Verifier later.
- **Example**: `examples/pay-the-bill` (an injected payee is blocked, a recurring payment is asked, a forbidden call is blocked), run offline in the tests.
- **Unchanged for experiments**: `Engine(record_version="0.2-draft")` and the AgentDojo integration write exactly the records they wrote before (checked on every engine record in the SDK and EXP-01-dyn tests).

Not in this alpha: spending limits across calls, redaction policy, `run.stop`, framework adapters, delegation, a remote Verifier, OTel names for 0.2 records. See ROADMAP.md.
