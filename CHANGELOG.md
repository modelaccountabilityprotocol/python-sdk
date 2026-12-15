# Changelog

## 0.2.0a2 (Dec 2026), alpha

Fixes to 0.2.0a1 found by running every documented scenario in a clean folder, and the run's receipt. No other new features; the rest of 0.2.0 is unchanged on the roadmap.

- **Resuming a run from its log.** A `Run` opened on a log that already holds the run rebuilds what the checks need from the records: call budgets (succeeded and uncertain calls), tool outputs written inline, refused actions (`G5`) and the history the Verifier reads. In 0.2.0a1 a new process started with empty counters, so after a crash and `recover()` a task allowed one payment could make a second. `recover()` now counts the calls it marks `uncertain`.
- **Retries of uncertain calls** (spec §5.6). The rule check is `ask` (rule code `retry`) unless the grant sets `idempotent_retry` and the call carries an `idempotency_key`; the retry is checked against the budget as it stood before the uncertain attempt. `retry_of` must name a call whose outcome is `uncertain` or `failed` (`ValueError` otherwise). Grants read `idempotent_retry`.
- **The receipt** (spec §7.4). `run.close()` returns `{map_receipt, run_id, heads: [{agent_id, seq, digest}], issued_at}`, the digest of each agent's last record; `with mactp.run(...) as run:` closes on the way out, also on an exception; `receipt=` on `mactp.run` hands it on (best effort: a failure warns, the receipt is still returned). A closed run refuses further calls. `mactp verify-log LOG --receipt FILE` and `mactp.shared.record.verify_receipt` check a log against it: a changed last record, or records removed from or added to the end, fail.
- **`mactp audit`** fails on a folder that does not exist or holds no `map_records.jsonl` (0.2.0a1 reported `ok`). Logs written by `mactp.run` are checked with `mactp verify-log`.
- Docs: README "What the log proves"; the pay-the-bill example closes its run, writes `out/receipt.json` and checks the log against it; its table now says step 5 is escalated and declined by the principal.
- Tests: `tests/test_run_a2.py` (16), each failing on 0.2.0a1 where it covers a fix.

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
